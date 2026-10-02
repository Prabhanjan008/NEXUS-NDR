from datetime import datetime
from typing import Tuple, Dict, Any, List
import pandas as pd
import numpy as np

from app.utils.data_validator import DataValidator


class CleaningReport:
    """Encapsulates data cleaning metrics and telemetry."""
    def __init__(self):
        self.rows_received: int = 0
        self.rows_valid: int = 0
        self.rows_removed: int = 0
        self.rows_modified: int = 0
        self.missing_values: int = 0
        self.duplicate_rows: int = 0
        self.invalid_records: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            "rows_received": self.rows_received,
            "rows_valid": self.rows_valid,
            "rows_removed": self.rows_removed,
            "rows_modified": self.rows_modified,
            "missing_values": self.missing_values,
            "duplicate_rows": self.duplicate_rows,
            "invalid_records": self.invalid_records,
        }


class DataNormalizer:
    """
    Cleans, deduplicates, and normalizes canonical flow records.
    Produces comprehensive cleaning audit telemetry.
    """

    @classmethod
    def normalize_timestamp(cls, ts_val: Any) -> str:
        """
        Converts varied timestamp formats (Unix epoch, datetime strings, ISO)
        into standardized clean ISO-8601 strings.
        """
        if pd.isna(ts_val) or ts_val is None:
            return datetime.utcnow().isoformat()

        if isinstance(ts_val, (int, float)):
            try:
                # Distinguish seconds vs milliseconds/microseconds epoch
                if ts_val > 1e12:
                    return datetime.utcfromtimestamp(ts_val / 1000.0).isoformat()
                return datetime.utcfromtimestamp(ts_val).isoformat()
            except Exception:
                return datetime.utcnow().isoformat()

        try:
            parsed = pd.to_datetime(ts_val, utc=True)
            return parsed.tz_convert(None).isoformat()
        except Exception:
            return datetime.utcnow().isoformat()


    @classmethod
    def clean_and_normalize(cls, df: pd.DataFrame) -> Tuple[pd.DataFrame, CleaningReport]:
        """
        Executes complete cleaning pipeline and outputs sanitized DataFrame and audit report.
        """
        report = CleaningReport()
        report.rows_received = len(df)

        if df.empty:
            return df, report

        work_df = df.copy()

        # Count and remove total duplicate rows
        duplicates_mask = work_df.duplicated()
        report.duplicate_rows = int(duplicates_mask.sum())
        if report.duplicate_rows > 0:
            work_df = work_df[~duplicates_mask].copy()

        # Handle Infinite values and NaNs in numeric columns
        numeric_cols = ["src_port", "dst_port", "duration", "packets", "bytes"]
        for col in numeric_cols:
            if col in work_df.columns:
                # Count NaNs / Infs
                bad_mask = work_df[col].isna() | np.isinf(work_df[col])
                report.missing_values += int(bad_mask.sum())
                # Replace inf with nan, then convert to numeric
                work_df[col] = pd.to_numeric(work_df[col].replace([np.inf, -np.inf], np.nan), errors="coerce")

        # Fill missing numeric values with safe defaults
        work_df["duration"] = work_df["duration"].fillna(0.0).clip(lower=0.0)
        work_df["packets"] = work_df["packets"].fillna(1).clip(lower=0).astype(int)
        work_df["bytes"] = work_df["bytes"].fillna(64).clip(lower=0).astype(int)
        work_df["src_port"] = work_df["src_port"].fillna(0).clip(lower=0, upper=65535).astype(int)
        work_df["dst_port"] = work_df["dst_port"].fillna(0).clip(lower=0, upper=65535).astype(int)

        # Validate IP addresses and protocols row by row
        valid_indices: List[int] = []
        for idx, row in work_df.iterrows():
            src_ip = str(row["src_ip"]).strip()
            dst_ip = str(row["dst_ip"]).strip()

            if not (DataValidator.is_valid_ip(src_ip) and DataValidator.is_valid_ip(dst_ip)):
                report.invalid_records += 1
                continue

            valid_indices.append(idx)

        # Filter to valid records
        clean_df = work_df.loc[valid_indices].copy()

        # Normalize protocols and timestamps
        clean_df["protocol"] = clean_df["protocol"].apply(DataValidator.normalize_protocol)
        clean_df["timestamp"] = clean_df["timestamp"].apply(cls.normalize_timestamp)

        report.rows_valid = len(clean_df)
        report.rows_removed = report.rows_received - report.rows_valid
        report.rows_modified = int(report.missing_values + (clean_df["duration"] == 0).sum())

        return clean_df, report
