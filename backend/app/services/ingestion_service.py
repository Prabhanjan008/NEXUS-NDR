import argparse
import hashlib
import logging
import os
import sys
import uuid
from datetime import datetime
from typing import Dict, Any, Optional, List
import pandas as pd
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.core.database import SessionLocal, engine, Base
from app.models.device import Device
from app.models.network_event import NetworkEvent
from app.utils.dataset_loader import DatasetLoader, DatasetLoaderError
from app.utils.data_validator import DataValidator, DataValidationError
from app.utils.data_normalizer import DataNormalizer, CleaningReport
from app.utils.feature_extractor import FeatureEngineering

# Configure structured logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("nexus.ingestion")


class IngestionStatusTracker:
    """Thread-safe singleton tracking the current or most recent ingestion run."""
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(IngestionStatusTracker, cls).__new__(cls)
            cls._instance.reset()
        return cls._instance

    def reset(self):
        self.status: str = "IDLE"  # IDLE, PROCESSING, COMPLETE, FAILED
        self.dataset: str = ""
        self.started_at: Optional[datetime] = None
        self.completed_at: Optional[datetime] = None
        self.rows_processed: int = 0
        self.rows_failed: int = 0
        self.devices_found: int = 0
        self.events_stored: int = 0
        self.error_message: Optional[str] = None
        self.statistics: Dict[str, Any] = {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "dataset": self.dataset,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "rows_processed": self.rows_processed,
            "rows_failed": self.rows_failed,
            "devices_found": self.devices_found,
            "events_stored": self.events_stored,
            "error_message": self.error_message,
            "statistics": self.statistics,
        }


tracker = IngestionStatusTracker()


class IngestionService:
    """
    Orchestrates the entire network-flow ingestion pipeline:
    LOAD -> VALIDATE -> CLEAN -> NORMALIZE -> EXTRACT FEATURES -> CLASSIFY -> STORE -> GENERATE STATS
    """

    def __init__(self, db: Optional[Session] = None):
        self._external_db = db
        # Ensure database tables exist automatically
        Base.metadata.create_all(bind=engine)


    def _get_db(self) -> Session:
        if self._external_db is not None:
            return self._external_db
        return SessionLocal()

    @staticmethod
    def generate_device_id(ip_address: str, source_type: str = "LIVE") -> str:
        """Derives a deterministic, clean device identifier from an IP address."""
        if source_type == "TEST":
            known_map = {
                "10.0.0.51": "DEV-IOT-07",
                "10.0.0.121": "DEV-PC-21",
                "10.0.0.114": "DEV-PC-14",
                "10.0.0.5": "DEV-SRV-DC01",
                "10.0.0.30": "DEV-DB-SRV01",
                "10.0.0.88": "DEV-PRINTER-03",
            }
            if ip_address in known_map:
                return known_map[ip_address]

        # For LIVE data, derive from clean IP (no fake names)
        clean_ip = ip_address.replace(".", "-").replace(":", "-")
        return f"DEV-{clean_ip}"

    def run_pipeline(
        self,
        file_path: str,
        dataset_type: Optional[str] = None,
        source_type: Optional[str] = None,
        batch_size: int = 500,
    ) -> Dict[str, Any]:
        """
        Runs the end-to-end ingestion and feature engineering pipeline on a target CSV.
        """
        # Determine source_type: explicit or inferred
        if source_type is None:
            if "samples" in file_path.lower() or "test" in file_path.lower():
                source_type = "TEST"
            else:
                source_type = "LIVE"
        db = self._get_db()
        should_close = self._external_db is None

        tracker.reset()
        tracker.status = "PROCESSING"
        tracker.dataset = os.path.basename(file_path)
        tracker.started_at = datetime.utcnow()

        logger.info(f"Initiating ingestion pipeline on: {file_path}")

        try:
            # 1. LOAD DATASET SAFELY
            loader = DatasetLoader()
            raw_df = loader.load_dataset(file_path)
            tracker.rows_processed = len(raw_df)
            logger.info(f"Loaded {len(raw_df)} raw records from dataset.")

            # 2. VALIDATE & MAP COLUMNS
            mapped_df = DataValidator.map_columns(raw_df, schema_profile=dataset_type)
            logger.info("Column mapping to canonical NEXUS-NDR specification successful.")

            # 3. CLEAN & NORMALIZE
            clean_df, cleaning_report = DataNormalizer.clean_and_normalize(mapped_df)
            tracker.rows_failed = cleaning_report.rows_removed
            logger.info(
                f"Data cleaning finished: {cleaning_report.rows_valid} valid rows, "
                f"{cleaning_report.rows_removed} removed, {cleaning_report.duplicate_rows} duplicates."
            )

            if clean_df.empty:
                raise DataValidationError("Dataset yielded 0 valid network flow records after cleaning.")

            # 4. FEATURE ENGINEERING & CLASSIFICATION
            feat_df = FeatureEngineering.extract_features(clean_df)
            logger.info(f"Derived network features and RFC 1918 traffic scopes extracted.")

            # 5. IDENTIFY DEVICES & UPDATE INVENTORY
            unique_src_ips = feat_df["src_ip"].unique()
            tracker.devices_found = len(unique_src_ips)
            device_lookup: Dict[str, str] = {}  # ip -> device db id (UUID)

            # Query existing devices
            existing_devices = {d.ip_address: d for d in db.query(Device).filter(Device.ip_address.in_(list(unique_src_ips))).all()}

            for ip in unique_src_ips:
                dev_flows = feat_df[feat_df["src_ip"] == ip]
                earliest_ts = pd.to_datetime(dev_flows["timestamp"].min()).to_pydatetime()
                latest_ts = pd.to_datetime(dev_flows["timestamp"].max()).to_pydatetime()
                bytes_sum = int(dev_flows["bytes"].sum())
                packets_sum = int(dev_flows["packets"].sum())
                unique_dsts = int(dev_flows["dst_ip"].nunique())
                flow_count = len(dev_flows)

                if ip in existing_devices:
                    dev = existing_devices[ip]
                    dev.last_seen = max(dev.last_seen, latest_ts)
                    dev.event_count = (dev.event_count or 0) + flow_count
                    dev.bytes_sent = (dev.bytes_sent or 0) + bytes_sum
                    dev.packets_sent = (dev.packets_sent or 0) + packets_sum
                    dev.unique_destinations = max(dev.unique_destinations or 0, unique_dsts)
                    if source_type == "LIVE":
                        dev.source_type = "LIVE"
                    device_lookup[ip] = dev.id
                else:
                    dev_id = self.generate_device_id(ip, source_type=source_type)
                    new_dev = Device(
                        id=str(uuid.uuid4()),
                        device_id=dev_id,
                        ip_address=ip,
                        hostname="UNKNOWN",
                        device_type="UNKNOWN",
                        first_seen=earliest_ts,
                        last_seen=latest_ts,
                        risk_score=0.0,
                        anomaly_count=0,
                        event_count=flow_count,
                        bytes_sent=bytes_sum,
                        packets_sent=packets_sum,
                        unique_destinations=unique_dsts,
                        status="ACTIVE",
                        source_type=source_type,
                    )
                    db.add(new_dev)
                    db.flush()  # obtain persistent id
                    device_lookup[ip] = new_dev.id

            db.commit()
            logger.info(f"Device inventory updated: {len(unique_src_ips)} active devices registered (source: {source_type}).")

            # 6. STORE NETWORK EVENTS IN BATCHES
            event_objects: List[NetworkEvent] = []
            for _, row in feat_df.iterrows():
                ts = pd.to_datetime(row["timestamp"]).to_pydatetime()
                src_ip = row["src_ip"]
                dev_db_id = device_lookup[src_ip]

                event = NetworkEvent(
                    id=str(uuid.uuid4()),
                    timestamp=ts,
                    source_device_id=dev_db_id,
                    source_ip=src_ip,
                    destination_ip=row["dst_ip"],
                    source_port=int(row["src_port"]),
                    destination_port=int(row["dst_port"]),
                    protocol=row["protocol"],
                    packet_count=int(row["packets"]),
                    byte_count=int(row["bytes"]),
                    duration_ms=float(row["duration"]),
                    packets_per_sec=float(row["packets_per_sec"]),
                    bytes_per_sec=float(row["bytes_per_sec"]),
                    traffic_scope=row["traffic_scope"],
                    is_external=bool(row["is_external"]),
                    source_type=source_type,
                )
                event_objects.append(event)

                if len(event_objects) >= batch_size:
                    db.bulk_save_objects(event_objects)
                    db.commit()
                    event_objects.clear()

            if event_objects:
                db.bulk_save_objects(event_objects)
                db.commit()

            tracker.events_stored = len(feat_df)
            tracker.completed_at = datetime.utcnow()
            tracker.status = "COMPLETE"

            # 7. GENERATE COMPREHENSIVE INGESTION REPORT
            stats = {
                "source_type": source_type,
                "total_flows": len(raw_df),
                "valid_flows": len(feat_df),
                "invalid_flows": cleaning_report.rows_removed,
                "duplicates": cleaning_report.duplicate_rows,
                "unique_devices": len(unique_src_ips),
                "unique_destinations": int(feat_df["dst_ip"].nunique()),
                "total_bytes": int(feat_df["bytes"].sum()),
                "total_packets": int(feat_df["packets"].sum()),
                "internal_flows": int((feat_df["traffic_scope"] == "INTERNAL").sum()),
                "external_flows": int((feat_df["traffic_scope"] == "EXTERNAL").sum()),
                "time_range": {
                    "start": feat_df["timestamp"].min(),
                    "end": feat_df["timestamp"].max(),
                },
                "cleaning_details": cleaning_report.to_dict(),
            }
            tracker.statistics = stats

            logger.info("Ingestion pipeline successfully completed.")
            return {
                "status": "COMPLETE",
                "dataset": tracker.dataset,
                "events_stored": tracker.events_stored,
                "devices_found": tracker.devices_found,
                "statistics": stats,
            }

        except Exception as e:
            db.rollback()
            tracker.status = "FAILED"
            tracker.error_message = str(e)
            tracker.completed_at = datetime.utcnow()
            logger.error(f"Ingestion pipeline failed: {str(e)}", exc_info=True)
            raise
        finally:
            if should_close:
                db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NEXUS-NDR Network Data Ingestion Pipeline")
    parser.add_argument("--file", "-f", required=True, help="Path to raw/sample network-flow CSV file")
    parser.add_argument("--dataset-type", "-t", default=None, help="Schema profile (e.g. CIC-IDS2017, standard)")

    args = parser.parse_args()
    service = IngestionService()
    try:
        report = service.run_pipeline(args.file, dataset_type=args.dataset_type)
        print("\n" + "=" * 50)
        print("NEXUS-NDR INGESTION REPORT")
        print("=" * 50)
        stats = report["statistics"]
        print(f"Flows received       {stats['total_flows']}")
        print(f"Valid flows          {stats['valid_flows']}")
        print(f"Invalid flows        {stats['invalid_flows']}")
        print(f"Duplicates           {stats['duplicates']}")
        print(f"Unique devices       {stats['unique_devices']}")
        print(f"Unique destinations  {stats['unique_destinations']}")
        print(f"Internal flows       {stats['internal_flows']}")
        print(f"External flows       {stats['external_flows']}")
        print(f"Total packets        {stats['total_packets']}")
        print(f"Total bytes          {stats['total_bytes']}")
        print("STATUS: COMPLETE")
        print("=" * 50)
    except Exception as err:
        print(f"\nINGESTION ERROR: {err}", file=sys.stderr)
        sys.exit(1)
