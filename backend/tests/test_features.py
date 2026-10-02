import pytest
import pandas as pd
from app.utils.feature_extractor import FeatureEngineering


def test_traffic_scope_classification():
    # Internal to Internal
    assert FeatureEngineering.classify_traffic_scope("10.0.0.1", "10.0.0.2") == "INTERNAL"
    assert FeatureEngineering.classify_traffic_scope("192.168.1.10", "172.16.0.5") == "INTERNAL"

    # Internal to External
    assert FeatureEngineering.classify_traffic_scope("10.0.0.1", "93.184.216.34") == "EXTERNAL"
    assert FeatureEngineering.classify_traffic_scope("192.168.1.5", "8.8.8.8") == "EXTERNAL"


def test_port_classification():
    assert FeatureEngineering.classify_port(80) == "WELL_KNOWN"
    assert FeatureEngineering.classify_port(443) == "WELL_KNOWN"
    assert FeatureEngineering.classify_port(53) == "WELL_KNOWN"
    assert FeatureEngineering.classify_port(1883) == "REGISTERED"
    assert FeatureEngineering.classify_port(8080) == "REGISTERED"
    assert FeatureEngineering.classify_port(52100) == "DYNAMIC_EPHEMERAL"


def test_zero_duration_safe_division():
    df = pd.DataFrame([{
        "src_ip": "10.0.0.51",
        "dst_ip": "10.0.0.10",
        "src_port": 50000,
        "dst_port": 1883,
        "protocol": "TCP",
        "timestamp": "2026-10-02T00:00:00Z",
        "duration": 0.0,  # Zero duration flow!
        "packets": 10,
        "bytes": 500,
    }])

    feat = FeatureEngineering.extract_features(df)
    assert not feat["packets_per_sec"].isna().any()
    assert not feat["bytes_per_sec"].isna().any()
    assert feat.iloc[0]["packets_per_sec"] > 0
    assert feat.iloc[0]["bytes_per_sec"] > 0


def test_derived_features_generation():
    df = pd.DataFrame([
        {
            "src_ip": "10.0.0.121",
            "dst_ip": "93.184.216.34",
            "src_port": 52104,
            "dst_port": 443,
            "protocol": "TCP",
            "timestamp": "2026-10-02T00:00:00Z",
            "duration": 500.0,  # 0.5s
            "packets": 50,
            "bytes": 25000,
        },
        {
            "src_ip": "10.0.0.121",
            "dst_ip": "10.0.0.5",
            "src_port": 52106,
            "dst_port": 53,
            "protocol": "UDP",
            "timestamp": "2026-10-02T00:00:01Z",
            "duration": 20.0,
            "packets": 2,
            "bytes": 150,
        },
    ])

    feat = FeatureEngineering.extract_features(df)
    # packets_per_sec for first flow = 50 / 0.5 = 100.0
    assert feat.iloc[0]["packets_per_sec"] == 100.0
    # bytes_per_sec for first flow = 25000 / 0.5 = 50000.0
    assert feat.iloc[0]["bytes_per_sec"] == 50000.0
    # bytes_per_packet = 25000 / 50 = 500.0
    assert feat.iloc[0]["bytes_per_packet"] == 500.0
    # Traffic scope: first is external, second is internal
    assert feat.iloc[0]["traffic_scope"] == "EXTERNAL"
    assert feat.iloc[0]["is_external"] == True
    assert feat.iloc[1]["traffic_scope"] == "INTERNAL"
    assert feat.iloc[1]["is_external"] == False
    # Unique destinations for 10.0.0.121 should be 2
    assert feat.iloc[0]["unique_destinations"] == 2
