import pytest
import pandas as pd
from app.utils.data_validator import DataValidator, DataValidationError


def test_ip_validation():
    assert DataValidator.is_valid_ip("192.168.1.1") is True
    assert DataValidator.is_valid_ip("10.0.0.51") is True
    assert DataValidator.is_valid_ip("2001:db8::1") is True
    assert DataValidator.is_valid_ip("999.999.999.999") is False
    assert DataValidator.is_valid_ip("not-an-ip") is False
    assert DataValidator.is_valid_ip(None) is False
    assert DataValidator.is_valid_ip("") is False


def test_port_validation():
    assert DataValidator.is_valid_port(80) is True
    assert DataValidator.is_valid_port(443) is True
    assert DataValidator.is_valid_port(0) is True
    assert DataValidator.is_valid_port(65535) is True
    assert DataValidator.is_valid_port(-1) is False
    assert DataValidator.is_valid_port(70000) is False
    assert DataValidator.is_valid_port("invalid") is False


def test_protocol_normalization():
    assert DataValidator.normalize_protocol(6) == "TCP"
    assert DataValidator.normalize_protocol("6") == "TCP"
    assert DataValidator.normalize_protocol("tcp") == "TCP"
    assert DataValidator.normalize_protocol(17) == "UDP"
    assert DataValidator.normalize_protocol("udp") == "UDP"
    assert DataValidator.normalize_protocol(1) == "ICMP"
    assert DataValidator.normalize_protocol("icmp") == "ICMP"
    assert DataValidator.normalize_protocol("custom_proto") == "CUSTOM_PROTO"


def test_column_mapping_standard():
    raw_df = pd.DataFrame([{
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 1234,
        "dst_port": 80,
        "protocol": "TCP",
        "timestamp": "2026-10-02T00:00:00Z",
        "duration": 50.0,
        "packets": 5,
        "bytes": 500,
    }])
    mapped = DataValidator.map_columns(raw_df)
    assert list(mapped.columns) == DataValidator.CANONICAL_COLUMNS


def test_column_mapping_cic_ids():
    raw_df = pd.DataFrame([{
        " Source IP": "10.0.0.51",
        " Destination IP": "10.0.0.10",
        " Source Port": 49152,
        " Destination Port": 1883,
        " Protocol": 6,
        " Timestamp": "02/10/2026 08:00:00",
        " Flow Duration": 45000,
        " Total Fwd Packets": 5,
        " Total Length of Fwd Packets": 320,
    }])
    mapped = DataValidator.map_columns(raw_df, schema_profile="CIC-IDS2017")
    assert mapped.iloc[0]["src_ip"] == "10.0.0.51"
    assert mapped.iloc[0]["dst_port"] == 1883
