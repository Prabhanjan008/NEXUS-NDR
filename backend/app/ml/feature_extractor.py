from typing import List, Dict, Any, Tuple, Optional
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
import joblib


class FeatureExtractor:
    """
    Transforms canonical network flows into a high-dimensional feature matrix
    suitable for unsupervised anomaly detection (Isolation Forest).
    Handles scaling, one-hot encoding, and feature importance mappings.
    """

    NUMERICAL_FEATURES = [
        "packet_count",
        "byte_count",
        "duration_ms",
        "bytes_per_sec",
        "packets_per_sec",
        "bytes_per_packet",
        "dest_port_norm",
    ]

    BINARY_CATEGORICAL_FEATURES = [
        "is_external",
        "proto_tcp",
        "proto_udp",
        "proto_icmp",
        "port_well_known",
        "port_registered",
        "port_dynamic",
    ]

    FEATURE_NAMES = NUMERICAL_FEATURES + BINARY_CATEGORICAL_FEATURES

    def __init__(self):
        self.scaler = StandardScaler()
        self.is_fitted = False

    def extract_raw_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Derives engineered numerical and binary features from normalized flow DataFrame.
        """
        data = df.copy()

        # Derived volumetric rates
        duration_sec = np.maximum(data["duration_ms"] / 1000.0, 0.001)
        data["bytes_per_sec"] = data["byte_count"] / duration_sec
        data["packets_per_sec"] = data["packet_count"] / duration_sec
        data["bytes_per_packet"] = data["byte_count"] / np.maximum(data["packet_count"], 1)

        # Normalized port
        data["dest_port_norm"] = data["destination_port"] / 65535.0

        # Binary indicators
        data["is_external"] = data["is_external"].astype(float)
        data["proto_tcp"] = (data["protocol"] == "TCP").astype(float)
        data["proto_udp"] = (data["protocol"] == "UDP").astype(float)
        data["proto_icmp"] = (data["protocol"] == "ICMP").astype(float)

        # Port classification
        data["port_well_known"] = (data["port_class"] == "WELL_KNOWN").astype(float)
        data["port_registered"] = (data["port_class"] == "REGISTERED").astype(float)
        data["port_dynamic"] = (data["port_class"] == "DYNAMIC_EPHEMERAL").astype(float)

        return data[self.FEATURE_NAMES]

    def fit(self, df: pd.DataFrame) -> "FeatureExtractor":
        """
        Fits the StandardScaler on normal baseline flow data.
        Only scales continuous numerical features, keeping binary flags intact.
        """
        raw_features = self.extract_raw_features(df)
        self.scaler.fit(raw_features[self.NUMERICAL_FEATURES])
        self.is_fitted = True
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        """
        Transforms flows into scaled feature matrix for model inference.
        """
        if not self.is_fitted:
            raise RuntimeError("FeatureExtractor must be fitted on baseline data before transform.")

        raw_features = self.extract_raw_features(df)
        scaled_numerics = self.scaler.transform(raw_features[self.NUMERICAL_FEATURES])
        binary_part = raw_features[self.BINARY_CATEGORICAL_FEATURES].values

        return np.hstack([scaled_numerics, binary_part])

    def fit_transform(self, df: pd.DataFrame) -> np.ndarray:
        return self.fit(df).transform(df)

    def transform_single(self, flow: Dict[str, Any]) -> np.ndarray:
        """
        Transforms a single flow dictionary into a 1xD vector.
        """
        df = pd.DataFrame([flow])
        return self.transform(df)

    def save(self, filepath: str) -> None:
        """Serializes fitted scaler and configuration to disk."""
        joblib.dump({
            "scaler": self.scaler,
            "is_fitted": self.is_fitted,
            "feature_names": self.FEATURE_NAMES,
            "numerical_features": self.NUMERICAL_FEATURES,
        }, filepath)

    def load(self, filepath: str) -> None:
        """Restores fitted scaler and configuration from disk."""
        data = joblib.load(filepath)
        self.scaler = data["scaler"]
        self.is_fitted = data["is_fitted"]
