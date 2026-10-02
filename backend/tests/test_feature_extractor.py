import pytest
import pandas as pd
import numpy as np

from app.ml.preprocessor import FlowPreprocessor, FlowValidationError
from app.ml.feature_extractor import FeatureExtractor
from app.ml.traffic_generator import NetworkTrafficGenerator


def test_flow_validation_success():
    valid_record = {
        "source_ip": "10.0.0.51",
        "destination_ip": "10.0.0.10",
        "source_port": 49152,
        "destination_port": 1883,
        "protocol": "TCP",
        "packet_count": 5,
        "byte_count": 320,
        "duration_ms": 45.2,
    }
    sanitized = FlowPreprocessor.validate_flow(valid_record)
    assert sanitized["source_ip"] == "10.0.0.51"
    assert sanitized["is_external"] is False
    assert sanitized["port_class"] == "REGISTERED"
    assert sanitized["byte_count"] == 320


def test_flow_validation_external_detection():
    external_record = {
        "source_ip": "10.0.0.51",
        "destination_ip": "198.51.100.77",
        "source_port": 50000,
        "destination_port": 4444,
        "protocol": "TCP",
        "packet_count": 500,
        "byte_count": 780000,
        "duration_ms": 12000.0,
    }
    sanitized = FlowPreprocessor.validate_flow(external_record)
    assert sanitized["is_external"] is True


def test_flow_validation_failures():
    # Invalid IP
    with pytest.raises(FlowValidationError):
        FlowPreprocessor.validate_flow({
            "source_ip": "999.999.999.999",
            "destination_ip": "10.0.0.1",
            "source_port": 80,
            "destination_port": 80,
            "protocol": "TCP",
            "packet_count": 1,
            "byte_count": 10,
            "duration_ms": 1.0,
        })

    # Negative byte count
    with pytest.raises(FlowValidationError):
        FlowPreprocessor.validate_flow({
            "source_ip": "10.0.0.1",
            "destination_ip": "10.0.0.2",
            "source_port": 80,
            "destination_port": 80,
            "protocol": "TCP",
            "packet_count": 1,
            "byte_count": -50,
            "duration_ms": 1.0,
        })

    # Invalid Port (>65535)
    with pytest.raises(FlowValidationError):
        FlowPreprocessor.validate_flow({
            "source_ip": "10.0.0.1",
            "destination_ip": "10.0.0.2",
            "source_port": 70000,
            "destination_port": 80,
            "protocol": "TCP",
            "packet_count": 1,
            "byte_count": 100,
            "duration_ms": 1.0,
        })


def test_feature_extractor_pipeline():
    # Generate batch of normal flows
    df = NetworkTrafficGenerator.generate_normal_traffic(count=200)
    clean_df = FlowPreprocessor.process_dataframe(df)

    assert len(clean_df) == 200

    extractor = FeatureExtractor()
    transformed = extractor.fit_transform(clean_df)

    # Check shape: 200 samples x total features
    assert transformed.shape[0] == 200
    assert transformed.shape[1] == len(FeatureExtractor.FEATURE_NAMES)

    # Verify no NaN or Inf values
    assert not np.isnan(transformed).any()
    assert not np.isinf(transformed).any()

    # Test single flow transform
    sample_flow = clean_df.iloc[0].to_dict()
    single_vector = extractor.transform_single(sample_flow)
    assert single_vector.shape == (1, len(FeatureExtractor.FEATURE_NAMES))
