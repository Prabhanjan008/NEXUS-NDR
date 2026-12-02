"""
Phase 15 Automated Tests:
- Hybrid Multi-Class Threat Classifier (model comparison, CV, macro-F1, explainability)
- IP & Port Threat Intelligence Enrichment
- Threat Intelligence & Attack Lab REST APIs
"""

from fastapi.testclient import TestClient

from app.main import app
from app.services.threat_classifier_service import threat_classifier_service
from app.services.threat_intel_service import threat_intel_service

client = TestClient(app)


def test_classifier_training_and_quality():
    status_data = threat_classifier_service.train_classifier(save_artifact=False, random_state=42)
    assert status_data["is_ready"] is True
    assert status_data["class_count"] >= 9
    assert status_data["metrics"]["accuracy"] >= 0.90
    assert status_data["metrics"]["macro_f1"] >= 0.90
    assert len(status_data["metrics"]["model_comparison"]) == 2
    assert len(status_data["feature_importances"]) == 18


def test_attack_class_predictions_and_mitre_mapping():
    test_cases = [
        (
            {
                "source_ip": "198.51.100.44",
                "destination_ip": "10.0.0.5",
                "source_port": 51200,
                "destination_port": 3389,
                "protocol": "TCP",
                "duration": 0.001,
                "packet_count": 1,
                "byte_count": 44,
            },
            "PORT_SCAN_SYN",
            "T1046",
        ),
        (
            {
                "source_ip": "203.0.113.88",
                "destination_ip": "10.0.0.53",
                "source_port": 24001,
                "destination_port": 53,
                "protocol": "UDP",
                "duration": 0.2,
                "packet_count": 6000,
                "byte_count": 4800000,
            },
            "DDOS_DNS_AMPLIFICATION",
            "T1498.002",
        ),
        (
            {
                "source_ip": "10.0.0.30",
                "destination_ip": "185.220.101.5",
                "source_port": 55000,
                "destination_port": 443,
                "protocol": "TCP",
                "duration": 110.0,
                "packet_count": 72000,
                "byte_count": 95000000,
            },
            "DATA_EXFILTRATION_BURST",
            "T1048",
        ),
        (
            {
                "source_ip": "194.26.29.112",
                "destination_ip": "10.0.0.22",
                "source_port": 44123,
                "destination_port": 22,
                "protocol": "TCP",
                "duration": 0.45,
                "packet_count": 11,
                "byte_count": 1500,
            },
            "BRUTE_FORCE_SSH",
            "T1110",
        ),
        (
            {
                "source_ip": "10.0.0.105",
                "destination_ip": "198.51.100.99",
                "source_port": 0,
                "destination_port": 0,
                "protocol": "ICMP",
                "duration": 0.03,
                "packet_count": 18,
                "byte_count": 23400,
            },
            "ICMP_COVERT_TUNNEL",
            "T1095",
        ),
    ]

    for flow, expected_attack, expected_mitre in test_cases:
        res = threat_classifier_service.classify_flow(flow=flow, anomaly_score=0.74, threshold=0.6176)
        assert res["attack_type"] == expected_attack, f"Expected {expected_attack}, got {res['attack_type']}"
        assert res["mitre_id"] == expected_mitre
        assert res["risk_score"] >= 50
        assert len(res["feature_attributions"]) >= 3
        assert len(res["remediation_steps"]) >= 1


def test_zero_day_isolation_forest_fallback():
    benign_like = {
        "source_ip": "10.0.0.101",
        "destination_ip": "142.250.190.46",
        "source_port": 55432,
        "destination_port": 443,
        "protocol": "TCP",
        "duration": 2.1,
        "packet_count": 18,
        "byte_count": 9200,
    }
    res_normal = threat_classifier_service.classify_flow(flow=benign_like, anomaly_score=0.42, threshold=0.6176)
    assert res_normal["attack_type"] == "BENIGN_NORMAL"

    res_zeroday = threat_classifier_service.classify_flow(flow=benign_like, anomaly_score=0.81, threshold=0.6176)
    assert res_zeroday["attack_type"] != "BENIGN_NORMAL"


def test_threat_intel_ip_and_port():
    mal = threat_intel_service.enrich_ip("185.220.101.5")
    assert mal["reputation"] == "MALICIOUS"
    assert "TOR_EXIT_NODE" in mal["risk_tags"]

    trusted = threat_intel_service.enrich_ip("142.250.190.46")
    assert trusted["reputation"] == "TRUSTED"

    lan = threat_intel_service.enrich_ip("10.0.0.5")
    assert lan["scope"] == "INTERNAL"

    port_smb = threat_intel_service.get_port_intel(445, "TCP")
    assert port_smb["risk"] == "CRITICAL"


def test_threat_api_endpoints():
    r_status = client.get("/api/threat/classifier/status")
    assert r_status.status_code == 200
    assert r_status.json()["is_ready"] is True

    r_scenarios = client.get("/api/threat/scenarios")
    assert r_scenarios.status_code == 200
    assert r_scenarios.json()["total"] == 8

    r_classify = client.post(
        "/api/threat/classify",
        json={
            "source_ip": "194.26.29.112",
            "destination_ip": "10.0.0.22",
            "source_port": 51111,
            "destination_port": 22,
            "protocol": "TCP",
            "packet_count": 12,
            "byte_count": 1650,
            "duration": 0.4,
        },
    )
    assert r_classify.status_code == 200
    body = r_classify.json()
    assert body["attack_type"] == "BRUTE_FORCE_SSH"
    assert body["mitre_id"] == "T1110"

    r_intel = client.get("/api/threat/intel/185.220.101.5")
    assert r_intel.status_code == 200
    assert r_intel.json()["intel"]["reputation"] == "MALICIOUS"

    r_mitre = client.get("/api/threat/mitre-matrix")
    assert r_mitre.status_code == 200
    assert "techniques" in r_mitre.json()
