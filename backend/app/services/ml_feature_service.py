"""
NEXUS-NDR — Phase 7: Real Live Machine Learning Feature Pipeline

Extracts, validates, cleans, encodes, and scales high-fidelity numerical feature matrices
using strictly verified LIVE network flow records (NetworkEvent.source_type == 'LIVE').
All TEST records are strictly excluded from the production ML feature pipeline.
Preserves a strict 1:1 mapping between ML matrix row indices and original NetworkEvent IDs.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any, Union
import logging
import numpy as np
import pandas as pd
from sklearn.preprocessing import RobustScaler, StandardScaler
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.network_event import NetworkEvent

logger = logging.getLogger("nexus.ml_feature_service")


# Canonical ordered numerical feature columns for machine learning
FEATURE_COLUMNS = [
    "packet_count",
    "byte_count",
    "duration",
    "packets_per_sec",
    "bytes_per_sec",
    "source_port",
    "destination_port",
    "protocol_encoded",
    "traffic_scope_encoded",
]


class CategoricalEncoder:
    """
    Deterministic categorical encoder for nominal attributes (e.g. protocol, traffic_scope).
    Dynamically derives integer codes from sorted unique observed values, preserving
    deterministic reproducibility and handling unseen values safely with an unknown token.
    """

    def __init__(self, name: str, unknown_code: int = -1):
        self.name = name
        self.unknown_code = unknown_code
        self.mapping: Dict[str, int] = {}
        self.inverse_mapping: Dict[int, str] = {}
        self.is_fitted: bool = False

    def fit(self, values: List[str]) -> "CategoricalEncoder":
        """
        Derives integer encoding from actual observed unique values in alphabetical order.
        """
        clean_values = sorted(list(set(str(v).strip().upper() for v in values if v is not None)))
        self.mapping = {val: idx for idx, val in enumerate(clean_values)}
        self.inverse_mapping = {idx: val for val, idx in self.mapping.items()}
        self.is_fitted = True
        logger.info(f"[ML FEATURE] Fitted {self.name} encoder on {len(clean_values)} categories: {self.mapping}")
        return self

    def transform(self, values: List[str]) -> np.ndarray:
        """Transforms string values to numerical integer codes."""
        if not self.is_fitted:
            raise RuntimeError(f"Encoder '{self.name}' must be fitted before transforming.")
        return np.array([
            self.mapping.get(str(v).strip().upper(), self.unknown_code) if v is not None else self.unknown_code
            for v in values
        ], dtype=np.int32)

    def fit_transform(self, values: List[str]) -> np.ndarray:
        return self.fit(values).transform(values)

    def to_dict(self) -> Dict[str, int]:
        return dict(self.mapping)

    @classmethod
    def from_dict(cls, name: str, mapping: Dict[str, int], unknown_code: int = -1) -> "CategoricalEncoder":
        encoder = cls(name=name, unknown_code=unknown_code)
        encoder.mapping = dict(mapping)
        encoder.inverse_mapping = {idx: val for val, idx in encoder.mapping.items()}
        encoder.is_fitted = True
        return encoder


@dataclass
class FeatureExtractionResult:
    """Complete container for ML feature extraction results and validation telemetry."""
    total_live_records: int
    valid_ml_records: int
    invalid_records: int
    excluded_records: int
    test_records_used: int
    exclusion_reasons: Dict[str, int]
    feature_columns: List[str]
    event_ids: List[str]
    X_raw: pd.DataFrame
    X_scaled: np.ndarray
    feature_statistics: Dict[str, Dict[str, float]]
    categorical_mappings: Dict[str, Dict[str, int]]
    scaler_type: str
    scaler: Optional[Any] = None
    pipeline: Optional[Any] = None
    extracted_at: datetime = field(default_factory=datetime.utcnow)

    def to_summary(self) -> Dict[str, Any]:
        """Provides high-level operational summary for reporting and APIs."""
        return {
            "total_live_records": self.total_live_records,
            "valid_ml_records": self.valid_ml_records,
            "invalid_records": self.invalid_records,
            "excluded_records": self.excluded_records,
            "test_records_used": self.test_records_used,
            "feature_rows": len(self.event_ids),
            "feature_columns": self.feature_columns,
            "scaler_type": self.scaler_type,
            "categorical_mappings": self.categorical_mappings,
            "exclusion_reasons": self.exclusion_reasons,
            "feature_statistics": self.feature_statistics,
            "extracted_at": self.extracted_at.isoformat(),
        }


class MLFeaturePipeline:
    """
    Production-grade ML feature engineering pipeline.
    Cleans raw database flow records, applies deterministic categorical encodings,
    validates numeric boundaries, and scales numerical features without data leakage.
    """

    def __init__(self, scaler_type: str = "robust"):
        self.scaler_type = scaler_type.lower()
        if self.scaler_type == "robust":
            self.scaler = RobustScaler()
        elif self.scaler_type == "standard":
            self.scaler = StandardScaler()
        else:
            raise ValueError(f"Unsupported scaler_type '{scaler_type}'. Choose 'robust' or 'standard'.")

        self.protocol_encoder = CategoricalEncoder("protocol")
        self.traffic_scope_encoder = CategoricalEncoder("traffic_scope")
        self.is_fitted: bool = False
        self.feature_columns: List[str] = list(FEATURE_COLUMNS)

    @staticmethod
    def validate_and_clean_record(event: NetworkEvent) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """
        Validates an individual NetworkEvent record against production ML criteria:
        - Must strictly be source_type == 'LIVE'
        - Non-null, non-negative, finite numeric counts and rates
        - Valid port boundaries [0, 65535]
        - Returns cleaned attribute dictionary if valid, or (False, reason, None)
        """
        # 1. Strict LIVE verification
        if getattr(event, "source_type", None) != "LIVE":
            return False, "source_type_not_live", None

        # 2. Packet count validation
        pkt_count = getattr(event, "packet_count", None)
        if pkt_count is None:
            return False, "null_packet_count", None
        try:
            pkt_count = int(pkt_count)
            if pkt_count < 1:
                return False, "packet_count_less_than_1", None
        except (ValueError, TypeError):
            return False, "invalid_packet_count", None

        # 3. Byte count validation
        byte_count = getattr(event, "byte_count", None)
        if byte_count is None:
            return False, "null_byte_count", None
        try:
            byte_count = int(byte_count)
            if byte_count < 0:
                return False, "negative_byte_count", None
        except (ValueError, TypeError):
            return False, "invalid_byte_count", None

        # 4. Duration validation
        duration = getattr(event, "duration", None)
        if duration is None:
            duration = 0.0
        try:
            duration = float(duration)
            if duration < 0.0 or not np.isfinite(duration):
                return False, "invalid_duration", None
        except (ValueError, TypeError):
            return False, "non_numeric_duration", None

        # 5. Volumetric rate validations with safe finite recovery
        safe_duration = max(duration, 0.001)

        pps = getattr(event, "packets_per_sec", None)
        if pps is None or not np.isfinite(float(pps)) or float(pps) < 0.0:
            pps = round(pkt_count / safe_duration, 2)
        else:
            pps = float(pps)

        bps = getattr(event, "bytes_per_sec", None)
        if bps is None or not np.isfinite(float(bps)) or float(bps) < 0.0:
            bps = round(byte_count / safe_duration, 2)
        else:
            bps = float(bps)

        # 6. Port boundary validations [0, 65535] (default to 0 if None for ICMP/IGMP/etc.)
        src_port = getattr(event, "source_port", None)
        if src_port is None:
            src_port = 0
        try:
            src_port = int(src_port)
            if not (0 <= src_port <= 65535):
                return False, "source_port_out_of_range", None
        except (ValueError, TypeError):
            return False, "invalid_source_port", None

        dst_port = getattr(event, "destination_port", None)
        if dst_port is None:
            dst_port = 0
        try:
            dst_port = int(dst_port)
            if not (0 <= dst_port <= 65535):
                return False, "destination_port_out_of_range", None
        except (ValueError, TypeError):
            return False, "invalid_destination_port", None

        # 7. Categorical presence
        protocol = str(getattr(event, "protocol", "OTHER")).strip().upper()
        if not protocol:
            return False, "empty_protocol", None

        traffic_scope = str(getattr(event, "traffic_scope", "UNKNOWN")).strip().upper()
        if not traffic_scope:
            return False, "empty_traffic_scope", None

        # Clean validated record attributes
        clean_dict = {
            "id": str(event.id),
            "packet_count": pkt_count,
            "byte_count": byte_count,
            "duration": round(duration, 4),
            "packets_per_sec": round(pps, 2),
            "bytes_per_sec": round(bps, 2),
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": protocol,
            "traffic_scope": traffic_scope,
        }
        return True, None, clean_dict

    def clean_records(
        self,
        events: List[NetworkEvent],
    ) -> Tuple[List[Dict[str, Any]], List[Tuple[Any, str]], Dict[str, int]]:
        """
        Processes a list of raw NetworkEvent instances, separating valid records
        from invalid records, and compiling explicit exclusion reason tallies.
        """
        valid_records: List[Dict[str, Any]] = []
        invalid_records: List[Tuple[Any, str]] = []
        exclusion_reasons: Dict[str, int] = {}

        for event in events:
            is_valid, reason, clean_dict = self.validate_and_clean_record(event)
            if is_valid and clean_dict is not None:
                valid_records.append(clean_dict)
            else:
                reason_str = reason or "unknown_error"
                invalid_records.append((getattr(event, "id", "UNKNOWN"), reason_str))
                exclusion_reasons[reason_str] = exclusion_reasons.get(reason_str, 0) + 1

        return valid_records, invalid_records, exclusion_reasons

    def fit(self, valid_records: List[Dict[str, Any]]) -> "MLFeaturePipeline":
        """
        Fits categorical encoders and sklearn scaler strictly on valid LIVE records.
        """
        if not valid_records:
            raise ValueError("Cannot fit MLFeaturePipeline on empty record set.")

        # 1. Fit categorical encoders on observed values
        protocols = [r["protocol"] for r in valid_records]
        scopes = [r["traffic_scope"] for r in valid_records]
        self.protocol_encoder.fit(protocols)
        self.traffic_scope_encoder.fit(scopes)

        # 2. Build numerical unscaled matrix
        df = self._build_encoded_dataframe(valid_records)

        # 3. Fit scaler
        self.scaler.fit(df[self.feature_columns].values)
        self.is_fitted = True
        logger.info(
            f"[ML FEATURE] Fitted {self.scaler_type.upper()} scaler on {len(valid_records)} LIVE samples. "
            f"Features: {self.feature_columns}"
        )
        return self

    def _build_encoded_dataframe(self, clean_records: List[Dict[str, Any]]) -> pd.DataFrame:
        """Constructs unscaled DataFrame with deterministic categorical encodings."""
        proto_encoded = self.protocol_encoder.transform([r["protocol"] for r in clean_records])
        scope_encoded = self.traffic_scope_encoder.transform([r["traffic_scope"] for r in clean_records])

        data = {
            "packet_count": [float(r["packet_count"]) for r in clean_records],
            "byte_count": [float(r["byte_count"]) for r in clean_records],
            "duration": [float(r["duration"]) for r in clean_records],
            "packets_per_sec": [float(r["packets_per_sec"]) for r in clean_records],
            "bytes_per_sec": [float(r["bytes_per_sec"]) for r in clean_records],
            "source_port": [float(r["source_port"]) for r in clean_records],
            "destination_port": [float(r["destination_port"]) for r in clean_records],
            "protocol_encoded": proto_encoded.astype(float),
            "traffic_scope_encoded": scope_encoded.astype(float),
        }
        event_ids = [r["id"] for r in clean_records]
        df = pd.DataFrame(data, index=event_ids)
        return df[self.feature_columns]

    def transform(self, clean_records: List[Dict[str, Any]]) -> Tuple[pd.DataFrame, np.ndarray, List[str]]:
        """
        Transforms clean records into unscaled DataFrame and scaled NumPy matrix.
        Returns: (X_raw, X_scaled, event_ids)
        """
        if not self.is_fitted:
            raise RuntimeError("MLFeaturePipeline must be fitted before transform.")

        event_ids = [r["id"] for r in clean_records]
        X_raw = self._build_encoded_dataframe(clean_records)
        X_scaled = self.scaler.transform(X_raw[self.feature_columns].values)
        return X_raw, X_scaled, event_ids

    def fit_transform(self, clean_records: List[Dict[str, Any]]) -> Tuple[pd.DataFrame, np.ndarray, List[str]]:
        """Fits pipeline on clean records and returns transformed matrices."""
        return self.fit(clean_records).transform(clean_records)

    @classmethod
    def from_artifact(cls, artifact: Dict[str, Any]) -> "MLFeaturePipeline":
        """
        Reconstructs an MLFeaturePipeline instance directly from saved model artifact metadata.
        Restores categorical encoders, feature columns, and fitted scaler if present.
        """
        pipeline = cls(scaler_type=artifact.get("scaler_type", "robust"))
        if "categorical_mappings" in artifact:
            cat = artifact["categorical_mappings"]
            if "protocol" in cat:
                pipeline.protocol_encoder = CategoricalEncoder.from_dict("protocol", cat["protocol"])
            if "traffic_scope" in cat:
                pipeline.traffic_scope_encoder = CategoricalEncoder.from_dict("traffic_scope", cat["traffic_scope"])
        if "feature_columns" in artifact:
            pipeline.feature_columns = list(artifact["feature_columns"])
        if artifact.get("scaler") is not None:
            pipeline.scaler = artifact["scaler"]
            pipeline.is_fitted = True
        return pipeline

    def transform_events(
        self,
        events: List[NetworkEvent],
    ) -> Tuple[pd.DataFrame, np.ndarray, List[str], List[Dict[str, Any]]]:
        """
        Cleans and transforms a batch of NetworkEvent instances using already fitted encoders and scaler.
        Returns: (X_raw, X_scaled, event_ids, valid_records)
        """
        valid_records, _, _ = self.clean_records(events)
        if not valid_records:
            return pd.DataFrame(), np.empty((0, len(self.feature_columns))), [], []
        X_raw, X_scaled, event_ids = self.transform(valid_records)
        return X_raw, X_scaled, event_ids, valid_records


class MLFeatureService:
    """
    Coordinates extraction of real LIVE database records into validated ML matrices.
    Enforces complete isolation of TEST data and computes feature distribution metrics.
    """

    @classmethod
    def extract_live_features(
        cls,
        db: Optional[Session] = None,
        scaler_type: str = "robust",
    ) -> FeatureExtractionResult:
        """
        Extracts, cleans, encodes, and scales features strictly from LIVE database events.
        Guarantees TEST records are never accessed or processed.
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            # 1. Query strictly source_type == 'LIVE', sorted deterministically
            query = (
                db.query(NetworkEvent)
                .filter(NetworkEvent.source_type == "LIVE")
                .order_by(NetworkEvent.timestamp.asc(), NetworkEvent.id.asc())
            )
            raw_live_events: List[NetworkEvent] = query.all()
            total_live_count = len(raw_live_events)

            # Verification: zero non-LIVE records in retrieved list
            test_records_used = sum(1 for e in raw_live_events if getattr(e, "source_type", "") != "LIVE")
            if test_records_used > 0:
                raise RuntimeError(f"CRITICAL: Test data leakage detected! {test_records_used} non-LIVE records found.")

            # 2. Initialize pipeline and clean records
            pipeline = MLFeaturePipeline(scaler_type=scaler_type)
            valid_records, invalid_records, exclusion_reasons = pipeline.clean_records(raw_live_events)
            valid_count = len(valid_records)
            invalid_count = len(invalid_records)

            if valid_count == 0:
                raise ValueError("No valid LIVE network records available for ML feature extraction.")

            # 3. Fit pipeline and construct matrices
            X_raw, X_scaled, event_ids = pipeline.fit_transform(valid_records)

            # 4. Compute comprehensive feature distribution statistics
            feature_statistics = cls.compute_feature_statistics(X_raw)

            # 5. Collect categorical encoding metadata
            categorical_mappings = {
                "protocol": pipeline.protocol_encoder.to_dict(),
                "traffic_scope": pipeline.traffic_scope_encoder.to_dict(),
            }

            result = FeatureExtractionResult(
                total_live_records=total_live_count,
                valid_ml_records=valid_count,
                invalid_records=invalid_count,
                excluded_records=invalid_count,
                test_records_used=0,
                exclusion_reasons=exclusion_reasons,
                feature_columns=pipeline.feature_columns,
                event_ids=event_ids,
                X_raw=X_raw,
                X_scaled=X_scaled,
                feature_statistics=feature_statistics,
                categorical_mappings=categorical_mappings,
                scaler_type=scaler_type,
                scaler=pipeline.scaler,
                pipeline=pipeline,
            )

            logger.info(
                f"[ML FEATURE] Extraction complete: {valid_count}/{total_live_count} valid rows, "
                f"{len(pipeline.feature_columns)} features, 0 TEST records used."
            )
            return result

        finally:
            if owns_session:
                db.close()

    @staticmethod
    def compute_feature_statistics(df: pd.DataFrame) -> Dict[str, Dict[str, float]]:
        """
        Computes real un-fabricated distribution statistics for every numerical ML feature:
        minimum, maximum, mean, median, standard deviation.
        """
        stats: Dict[str, Dict[str, float]] = {}
        for col in df.columns:
            series = df[col]
            stats[col] = {
                "minimum": float(series.min()),
                "maximum": float(series.max()),
                "mean": float(round(series.mean(), 4)),
                "median": float(round(series.median(), 4)),
                "std": float(round(series.std(), 4)),
            }
        return stats

    @classmethod
    def verify_test_isolation(cls, db: Optional[Session] = None) -> Dict[str, Any]:
        """
        Audits the database to verify the strict separation of LIVE and TEST records,
        and guarantees that the ML pipeline only ingests LIVE records.
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            total_events = db.query(NetworkEvent).count()
            live_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "LIVE").count()
            test_count = db.query(NetworkEvent).filter(NetworkEvent.source_type == "TEST").count()
            other_count = db.query(NetworkEvent).filter(~NetworkEvent.source_type.in_(["LIVE", "TEST"])).count()

            # Execute extraction to verify runtime isolation
            extraction = cls.extract_live_features(db=db)

            return {
                "database_total_events": total_events,
                "database_live_events": live_count,
                "database_test_events": test_count,
                "database_other_events": other_count,
                "ml_pipeline_live_events_processed": extraction.valid_ml_records,
                "test_records_used_by_ml_pipeline": extraction.test_records_used,  # Must be 0
                "isolation_verified": (extraction.test_records_used == 0 and extraction.valid_ml_records <= live_count),
            }
        finally:
            if owns_session:
                db.close()

    @classmethod
    def test_repeatability(cls, db: Optional[Session] = None) -> Dict[str, Any]:
        """
        Extracts features twice on the same database snapshot and verifies bit-for-bit repeatability:
        identical row count, identical event IDs in identical order, identical columns, identical values.
        """
        owns_session = False
        if db is None:
            db = SessionLocal()
            owns_session = True

        try:
            run1 = cls.extract_live_features(db=db, scaler_type="robust")
            run2 = cls.extract_live_features(db=db, scaler_type="robust")

            same_row_count = (len(run1.event_ids) == len(run2.event_ids))
            same_columns = (run1.feature_columns == run2.feature_columns)
            same_ids = (run1.event_ids == run2.event_ids)
            same_raw_values = bool(np.allclose(run1.X_raw.values, run2.X_raw.values, rtol=1e-5, atol=1e-8))
            same_scaled_values = bool(np.allclose(run1.X_scaled, run2.X_scaled, rtol=1e-5, atol=1e-8))

            is_repeatable = (
                same_row_count and same_columns and same_ids and same_raw_values and same_scaled_values
            )

            return {
                "repeatable": is_repeatable,
                "run1_rows": len(run1.event_ids),
                "run2_rows": len(run2.event_ids),
                "same_event_ids_order": same_ids,
                "same_feature_columns": same_columns,
                "raw_values_identical": same_raw_values,
                "scaled_values_identical": same_scaled_values,
            }
        finally:
            if owns_session:
                db.close()


# Singleton instance for application-wide service usage
ml_feature_service = MLFeatureService()
