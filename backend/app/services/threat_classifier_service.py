"""
NEXUS-NDR — Phase 15: Hybrid Multi-Class Attack Classifier, MITRE ATT&CK Mapper
& Per-Flow Feature Attribution (Explainability) Engine

Combines:
1. Supervised Multi-Class ML Attack Classifier (RandomForest vs ExtraTrees model selection
   with strict train/test split before scaling and 5-fold stratified CV) trained on 18
   behavioral flow features to classify 9 cyber threat classes + MITRE ATT&CK metadata.
2. Hybrid Fusion with Unsupervised Isolation Forest anomaly scores: catches BOTH known
   attack signatures and unknown Zero-Day behavioral anomalies.
3. Per-Flow Feature Attribution: computes exact deviation magnitude (robust z-score),
   direction (ELEVATED/SUPPRESSED/TYPICAL), percentage contribution, and human-readable
   explanation for each canonical network feature.
"""

import os
import math
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_recall_fscore_support,
    confusion_matrix,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.preprocessing import RobustScaler

from app.services.threat_intel_service import threat_intel_service

logger = logging.getLogger("nexus.threat_classifier")

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_DEFAULT_ARTIFACTS_DIR = _PROJECT_ROOT / "models" / "artifacts"
_DEFAULT_DATASET_PATH = _PROJECT_ROOT / "backend" / "data" / "cyber_attack_scenarios.csv"
_CLASSIFIER_ARTIFACT_NAME = "threat_classifier_v1.joblib"


# ============================================================================
# MITRE ATT&CK Knowledge Base & Remediation Playbooks
# ============================================================================

THREAT_CATALOG: Dict[str, Dict[str, Any]] = {
    "BENIGN_NORMAL": {
        "label": "Normal Baseline Traffic",
        "mitre_id": "NONE",
        "mitre_tactic": "Baseline",
        "mitre_technique": "Benign Network Communication",
        "base_severity": "LOW",
        "risk_weight": 0.0,
        "description": "Traffic aligns with expected enterprise baseline flow patterns.",
        "remediation": [
            "No containment action required; continue baseline monitoring.",
        ],
    },
    "PORT_SCAN_SYN": {
        "label": "TCP SYN Port Scan",
        "mitre_id": "T1046",
        "mitre_tactic": "Discovery",
        "mitre_technique": "Network Service Discovery",
        "base_severity": "MEDIUM",
        "risk_weight": 0.72,
        "description": "Rapid single-packet TCP probes across multiple service ports indicating active host reconnaissance.",
        "remediation": [
            "Block or rate-limit the scanning source IP at perimeter firewall / WAF.",
            "Audit exposed ports on the target host and disable unnecessary services.",
            "Correlate source IP against subsequent authentication or exploitation attempts.",
        ],
    },
    "DDOS_DNS_AMPLIFICATION": {
        "label": "DNS Amplification DDoS Flood",
        "mitre_id": "T1498.002",
        "mitre_tactic": "Impact",
        "mitre_technique": "Reflection Amplification",
        "base_severity": "CRITICAL",
        "risk_weight": 0.95,
        "description": "Extreme volumetric UDP/53 packet and bandwidth burst consistent with DNS reflection/amplification flooding.",
        "remediation": [
            "Enable DNS Response Rate Limiting (RRL) and drop unsolicited UDP/53 responses at edge.",
            "Activate upstream DDoS scrubbing / sinkhole rules for the attacking IP range.",
            "Verify internal DNS server recursion is restricted strictly to authorized subnets.",
        ],
    },
    "C2_COBALT_STRIKE_BEACON": {
        "label": "C2 Beacon Activity",
        "mitre_id": "T1071.001",
        "mitre_tactic": "Command and Control",
        "mitre_technique": "Application Layer Protocol: Web Protocols",
        "base_severity": "CRITICAL",
        "risk_weight": 0.92,
        "description": "Periodic low-volume encrypted heartbeats to a suspicious non-standard HTTPS endpoint (port 8443) indicative of C2 beaconing.",
        "remediation": [
            "Isolate the suspected compromised internal host from the production VLAN immediately.",
            "Block outbound traffic to the destination C2 IP/domain across firewall and DNS resolver.",
            "Acquire volatile memory / running process list from the source host for beacon payload triage.",
        ],
    },
    "DATA_EXFILTRATION_BURST": {
        "label": "Bulk Data Exfiltration",
        "mitre_id": "T1048",
        "mitre_tactic": "Exfiltration",
        "mitre_technique": "Exfiltration Over Alternative Protocol",
        "base_severity": "CRITICAL",
        "risk_weight": 0.98,
        "description": "Sustained multi-megabyte outbound data transfer from an internal asset to an untrusted external drop host.",
        "remediation": [
            "Terminate active outbound sessions from the source asset and block destination IP immediately.",
            "Audit database/file server access logs on the source host for unauthorized bulk dumps.",
            "Initiate Data Loss Prevention (DLP) incident response and preserve forensic flow logs.",
        ],
    },
    "LATERAL_SMB_SPREADING": {
        "label": "SMB Lateral Movement / Worm",
        "mitre_id": "T1021.002",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "Remote Services: SMB/Windows Admin Shares",
        "base_severity": "HIGH",
        "risk_weight": 0.88,
        "description": "Internal host probing adjacent subnet hosts over TCP/445 (SMB), characteristic of worm propagation or PsExec lateral movement.",
        "remediation": [
            "Quarantine the source workstation immediately to stop east-west subnet propagation.",
            "Block lateral TCP/445 traffic between workstations via host firewall / micro-segmentation.",
            "Verify SMBv1 is disabled and patch status (MS17-010 / latest security updates) across targeted hosts.",
        ],
    },
    "CRYPTOMINING_STRATUM": {
        "label": "Unauthorized Cryptomining",
        "mitre_id": "T1496",
        "mitre_tactic": "Impact",
        "mitre_technique": "Resource Hijacking",
        "base_severity": "HIGH",
        "risk_weight": 0.80,
        "description": "Long-lived keep-alive TCP connections to Stratum mining port (3333) indicating unauthorized compute hijacking.",
        "remediation": [
            "Block outbound Stratum mining pool IPs and common mining ports (3333, 4444, 14444).",
            "Inspect high-CPU processes and scheduled tasks/cron jobs on the internal source host.",
            "Investigate initial access vector (exposed Docker/SSH/web service) used to drop the miner.",
        ],
    },
    "BRUTE_FORCE_SSH": {
        "label": "SSH Brute-Force Attack",
        "mitre_id": "T1110",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "Brute Force",
        "base_severity": "HIGH",
        "risk_weight": 0.84,
        "description": "Repeated rapid short-duration TCP/22 authentication attempts targeting an internal SSH host.",
        "remediation": [
            "Block attacking source IP via firewall / fail2ban and enforce SSH key-only authentication.",
            "Inspect /var/log/auth.log on the target host to confirm no unauthorized logins succeeded.",
            "Restrict TCP/22 access to VPN/bastion allow-listed management networks only.",
        ],
    },
    "ICMP_COVERT_TUNNEL": {
        "label": "ICMP Covert Channel / Tunnel",
        "mitre_id": "T1095",
        "mitre_tactic": "Command and Control",
        "mitre_technique": "Non-Application Layer Protocol",
        "base_severity": "HIGH",
        "risk_weight": 0.86,
        "description": "Oversized ICMP payload packets (>1,000 bytes/packet vs standard 32-64B ping) indicating covert data smuggling.",
        "remediation": [
            "Drop oversized ICMP Echo Request/Reply payloads (>128 bytes) at perimeter firewalls.",
            "Inspect the internal source host for covert tunneling binaries (ptunnel, icmpsh, custom scripts).",
            "Review outbound ICMP egress policy and restrict external ping from sensitive subnets.",
        ],
    },
    "ZERO_DAY_ANOMALY": {
        "label": "Unknown Behavioral Anomaly",
        "mitre_id": "T1071",
        "mitre_tactic": "Suspicious Behavior",
        "mitre_technique": "Unclassified Statistical Outlier (Zero-Day Candidate)",
        "base_severity": "MEDIUM",
        "risk_weight": 0.65,
        "description": "Flagged by unsupervised Isolation Forest as significantly deviating from live baseline traffic, without matching a known supervised signature.",
        "remediation": [
            "Review top feature deviation attributions to identify unusual volume, port, or rate spikes.",
            "Validate whether the source/destination endpoints correspond to an authorized application or update.",
            "If benign, retrain baseline after confirmation; if suspicious, escalate for deep packet inspection.",
        ],
    },
}


# Engineered feature columns for the supervised classifier (18 features)
CLASSIFIER_FEATURE_COLUMNS = [
    "packet_count",
    "byte_count",
    "duration",
    "packets_per_sec",
    "bytes_per_sec",
    "bytes_per_packet",
    "source_port",
    "destination_port",
    "protocol_code",
    "traffic_scope_code",
    "log_packets",
    "log_bytes",
    "log_duration",
    "log_pps",
    "log_bps",
    "is_well_known_dst",
    "is_ephemeral_src",
    "is_icmp",
]

# Canonical 9 features + human-friendly baseline metadata for per-flow explainability
BASELINE_FEATURE_STATS: Dict[str, Dict[str, Any]] = {
    "packet_count": {"label": "Packet Count", "median": 18.0, "iqr": 24.0, "unit": "pkts"},
    "byte_count": {"label": "Byte Volume", "median": 8500.0, "iqr": 14000.0, "unit": "B"},
    "duration": {"label": "Flow Duration", "median": 2.4, "iqr": 3.8, "unit": "s"},
    "packets_per_sec": {"label": "Packet Rate", "median": 8.5, "iqr": 14.0, "unit": "pkt/s"},
    "bytes_per_sec": {"label": "Throughput", "median": 4200.0, "iqr": 9500.0, "unit": "B/s"},
    "bytes_per_packet": {"label": "Payload Density", "median": 420.0, "iqr": 350.0, "unit": "B/pkt"},
    "destination_port": {"label": "Destination Port", "median": 443.0, "iqr": 390.0, "unit": "port"},
    "source_port": {"label": "Source Port", "median": 55000.0, "iqr": 9000.0, "unit": "port"},
    "traffic_scope": {"label": "Perimeter Scope", "median": 0.0, "iqr": 1.0, "unit": ""},
}


def _classify_scope_from_ips(src_ip: str, dst_ip: str) -> str:
    def _is_priv(ip: str) -> bool:
        ip_s = str(ip or "")
        if ip_s.startswith("10.") or ip_s.startswith("192.168.") or ip_s.startswith("127."):
            return True
        if ip_s.startswith("172."):
            parts = ip_s.split(".")
            if len(parts) >= 2 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
                return True
        return False

    s_priv = _is_priv(src_ip)
    d_priv = _is_priv(dst_ip)
    if s_priv and d_priv:
        return "INTERNAL"
    return "EXTERNAL"


def _protocol_to_code(proto: str) -> int:
    p = str(proto or "TCP").strip().upper()
    if p == "ICMP":
        return 0
    if p == "TCP":
        return 1
    if p == "UDP":
        return 2
    return 3


def _scope_to_code(scope: str) -> int:
    s = str(scope or "EXTERNAL").strip().upper()
    if s == "INTERNAL":
        return 1
    return 0


def build_classifier_feature_row(flow: Dict[str, Any]) -> Dict[str, float]:
    """Deterministically engineers all 18 numerical features for a single network flow."""
    pkts = max(float(flow.get("packet_count", flow.get("packets", 1)) or 1), 1.0)
    bts = max(float(flow.get("byte_count", flow.get("bytes", 0)) or 0), 0.0)
    dur = max(float(flow.get("duration", 0.001) or 0.001), 0.001)

    pps = float(flow.get("packets_per_sec") or (pkts / dur))
    bps = float(flow.get("bytes_per_sec") or (bts / dur))
    if not math.isfinite(pps) or pps < 0:
        pps = pkts / dur
    if not math.isfinite(bps) or bps < 0:
        bps = bts / dur

    bpp = bts / pkts
    sport = int(flow.get("source_port", flow.get("src_port", 0)) or 0)
    dport = int(flow.get("destination_port", flow.get("dst_port", 0)) or 0)
    proto = str(flow.get("protocol", "TCP") or "TCP").upper()

    scope = flow.get("traffic_scope")
    if not scope:
        scope = _classify_scope_from_ips(
            flow.get("source_ip", flow.get("src_ip", "")),
            flow.get("destination_ip", flow.get("dst_ip", "")),
        )

    return {
        "packet_count": pkts,
        "byte_count": bts,
        "duration": dur,
        "packets_per_sec": pps,
        "bytes_per_sec": bps,
        "bytes_per_packet": bpp,
        "source_port": float(sport),
        "destination_port": float(dport),
        "protocol_code": float(_protocol_to_code(proto)),
        "traffic_scope_code": float(_scope_to_code(scope)),
        "log_packets": math.log1p(pkts),
        "log_bytes": math.log1p(bts),
        "log_duration": math.log1p(dur),
        "log_pps": math.log1p(max(pps, 0.0)),
        "log_bps": math.log1p(max(bps, 0.0)),
        "is_well_known_dst": 1.0 if 0 < dport < 1024 else 0.0,
        "is_ephemeral_src": 1.0 if sport >= 49152 else 0.0,
        "is_icmp": 1.0 if proto == "ICMP" else 0.0,
    }


def _generate_balanced_training_samples(seed: int = 42) -> pd.DataFrame:
    """
    Generates a clean, deterministic augmentation set matching realistic RFC / MITRE
    behavioral profiles (with overlap/variance) so rare attack classes have ample support
    for stratified cross-validation without overfitting on 12 samples.
    """
    rng = np.random.default_rng(seed)
    rows: List[Dict[str, Any]] = []

    def _add(src_ip, dst_ip, sport, dport, proto, dur, pkts, bts, label):
        rows.append({
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": int(sport),
            "dst_port": int(dport),
            "protocol": proto,
            "duration": round(float(max(dur, 0.001)), 4),
            "packets": int(max(pkts, 1)),
            "bytes": int(max(bts, 40)),
            "attack_type": label,
        })

    # Benign web / DNS / AD / video / file download diversity
    for _ in range(180):
        mode = rng.choice(["https", "dns", "ad", "streaming", "local"])
        if mode == "https":
            pkts = rng.integers(4, 90)
            dur = rng.uniform(0.08, 15.0)
            bts = pkts * rng.integers(80, 950)
            _add("10.0.0.101", "142.250.190.46", rng.integers(49152, 65535), 443, "TCP", dur, pkts, bts, "BENIGN_NORMAL")
        elif mode == "dns":
            pkts = rng.integers(2, 12)
            dur = rng.uniform(0.01, 1.2)
            bts = pkts * rng.integers(60, 260)
            _add("10.0.0.105", "10.0.0.5", rng.integers(49152, 65535), 53, "UDP", dur, pkts, bts, "BENIGN_NORMAL")
        elif mode == "ad":
            pkts = rng.integers(8, 50)
            dur = rng.uniform(0.2, 6.0)
            bts = pkts * rng.integers(120, 650)
            _add("10.0.0.102", "10.0.0.5", rng.integers(49152, 65535), rng.choice([88, 389, 636]), "TCP", dur, pkts, bts, "BENIGN_NORMAL")
        elif mode == "streaming":
            pkts = rng.integers(80, 650)
            dur = rng.uniform(5.0, 40.0)
            bts = pkts * rng.integers(700, 1400)
            _add("10.0.0.110", "151.101.1.140", rng.integers(49152, 65535), 443, "TCP", dur, pkts, bts, "BENIGN_NORMAL")
        else:
            pkts = rng.integers(3, 30)
            dur = rng.uniform(0.05, 4.0)
            bts = pkts * rng.integers(64, 500)
            _add("192.168.1.10", "192.168.1.1", rng.integers(49152, 65535), rng.choice([80, 443, 5353]), "UDP", dur, pkts, bts, "BENIGN_NORMAL")

    # 1. PORT_SCAN_SYN
    scan_ports = [21, 22, 23, 25, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080, 8443, 9200, 27017]
    for _ in range(70):
        _add("198.51.100.44", "10.0.0.5", rng.integers(35000, 65000), rng.choice(scan_ports), "TCP", rng.uniform(0.001, 0.008), rng.integers(1, 3), rng.integers(40, 128), "PORT_SCAN_SYN")

    # 2. DDOS_DNS_AMPLIFICATION
    for _ in range(60):
        pkts = rng.integers(2000, 12000)
        dur = rng.uniform(0.05, 0.7)
        bts = pkts * rng.integers(450, 1350)
        _add("203.0.113.88", "10.0.0.53", rng.integers(1024, 65535), 53, "UDP", dur, pkts, bts, "DDOS_DNS_AMPLIFICATION")

    # 3. C2_COBALT_STRIKE_BEACON
    for _ in range(65):
        _add("10.0.0.121", "45.33.32.156", rng.integers(49152, 62000), rng.choice([8443, 4444, 1337]), "TCP", rng.uniform(0.5, 2.2), rng.integers(4, 14), rng.integers(380, 1400), "C2_COBALT_STRIKE_BEACON")

    # 4. DATA_EXFILTRATION_BURST
    for _ in range(55):
        dur = rng.uniform(25.0, 240.0)
        pkts = rng.integers(25000, 120000)
        bts = rng.integers(30_000_000, 180_000_000)
        _add("10.0.0.30", "185.220.101.5", rng.integers(49152, 65000), rng.choice([443, 80, 21]), "TCP", dur, pkts, bts, "DATA_EXFILTRATION_BURST")

    # 5. LATERAL_SMB_SPREADING
    for _ in range(65):
        _add("10.0.0.114", f"10.0.0.{rng.integers(2, 250)}", rng.integers(49152, 62000), 445, "TCP", rng.uniform(0.01, 0.25), rng.integers(2, 10), rng.integers(140, 800), "LATERAL_SMB_SPREADING")

    # 6. CRYPTOMINING_STRATUM
    for _ in range(60):
        dur = rng.uniform(90.0, 720.0)
        pkts = rng.integers(80, 600)
        bts = pkts * rng.integers(60, 140)
        _add("10.0.0.155", "142.44.242.100", rng.integers(40000, 60000), rng.choice([3333, 14444]), "TCP", dur, pkts, bts, "CRYPTOMINING_STRATUM")

    # 7. BRUTE_FORCE_SSH
    for _ in range(70):
        _add("194.26.29.112", "10.0.0.22", rng.integers(32768, 65535), 22, "TCP", rng.uniform(0.12, 1.2), rng.integers(6, 20), rng.integers(850, 2600), "BRUTE_FORCE_SSH")

    # 8. ICMP_COVERT_TUNNEL
    for _ in range(60):
        pkts = rng.integers(8, 45)
        dur = rng.uniform(0.01, 0.2)
        bts = pkts * rng.integers(900, 1480)
        _add("10.0.0.105", "198.51.100.99", 0, 0, "ICMP", dur, pkts, bts, "ICMP_COVERT_TUNNEL")

    return pd.DataFrame(rows)


class ThreatClassifierService:
    """
    Production Hybrid Threat Classifier + MITRE ATT&CK Mapper + Explainability Service.
    """

    def __init__(self, artifacts_dir: Optional[str] = None, dataset_path: Optional[str] = None):
        self.artifacts_dir = Path(artifacts_dir) if artifacts_dir else _DEFAULT_ARTIFACTS_DIR
        self.dataset_path = Path(dataset_path) if dataset_path else _DEFAULT_DATASET_PATH
        self.artifact_path = self.artifacts_dir / _CLASSIFIER_ARTIFACT_NAME

        self.model: Optional[Any] = None
        self.scaler: Optional[RobustScaler] = None
        self.classes: List[str] = []
        self.model_name: str = "Not Loaded"
        self.model_version: str = "threat_clf_v1"
        self.metrics: Dict[str, Any] = {}
        self.feature_importances: List[Dict[str, Any]] = []
        self.baseline_stats: Dict[str, Dict[str, Any]] = dict(BASELINE_FEATURE_STATS)
        self.trained_at: Optional[str] = None
        self.is_ready: bool = False

        self._load_or_bootstrap()

    def _load_or_bootstrap(self) -> None:
        if self.artifact_path.exists():
            try:
                self._load_artifact()
                return
            except Exception as exc:
                logger.warning(f"[THREAT CLF] Artifact load failed, retraining: {exc}")

        try:
            self.train_classifier(save_artifact=True)
        except Exception as exc:
            logger.error(f"[THREAT CLF] Bootstrap training failed: {exc}")
            self.is_ready = False

    def _load_artifact(self) -> None:
        pack = joblib.load(self.artifact_path)
        self.model = pack["model"]
        if hasattr(self.model, "n_jobs"):
            self.model.n_jobs = 1  # Fast single-row inference (<1ms instead of threadpool overhead)
        self.scaler = pack["scaler"]
        self.classes = list(pack["classes"])
        self.model_name = pack.get("model_name", "RandomForestClassifier")
        self.model_version = pack.get("model_version", "threat_clf_v1")
        self.metrics = pack.get("metrics", {})
        self.feature_importances = pack.get("feature_importances", [])
        self.baseline_stats = pack.get("baseline_stats", dict(BASELINE_FEATURE_STATS))
        self.trained_at = pack.get("trained_at")
        self.is_ready = True
        logger.info(
            f"[THREAT CLF] Loaded {self.model_name} ({self.model_version}) | "
            f"Classes={len(self.classes)} | Macro-F1={self.metrics.get('macro_f1', 0):.4f}"
        )

    def train_classifier(self, save_artifact: bool = True, random_state: int = 42) -> Dict[str, Any]:
        """
        Trains and evaluates candidate multi-class classifiers following ML best practices:
        1. Loads labeled attack scenarios + balanced behavioral augmentation.
        2. Handles missing/invalid values explicitly.
        3. Splits stratified train/test sets strictly BEFORE fitting RobustScaler.
        4. Compares RandomForestClassifier vs ExtraTreesClassifier with 5-fold stratified CV.
        5. Selects best model by Macro F1, records confusion matrix & per-class metrics,
           and persists versioned artifact.
        """
        dfs = []
        csv_rows = 0
        if self.dataset_path.exists():
            raw_df = pd.read_csv(self.dataset_path)
            csv_rows = len(raw_df)
            dfs.append(raw_df)

        aug_df = _generate_balanced_training_samples(seed=random_state)
        dfs.append(aug_df)

        full_df = pd.concat(dfs, ignore_index=True)

        # Explicit missing / invalid value handling
        missing_before = int(full_df[["packets", "bytes", "duration", "attack_type"]].isna().sum().sum())
        full_df = full_df.dropna(subset=["attack_type"]).copy()
        for col, default_val in [("packets", 1), ("bytes", 64), ("duration", 0.001), ("src_port", 0), ("dst_port", 0)]:
            if col in full_df.columns:
                full_df[col] = pd.to_numeric(full_df[col], errors="coerce").fillna(default_val)
        full_df["protocol"] = full_df.get("protocol", pd.Series(["TCP"] * len(full_df))).fillna("TCP")

        # Engineer 18 behavioral features
        feat_rows = [build_classifier_feature_row(rec) for rec in full_df.to_dict(orient="records")]
        X_df = pd.DataFrame(feat_rows)[CLASSIFIER_FEATURE_COLUMNS]
        X_df = X_df.replace([np.inf, -np.inf], np.nan).fillna(0.0)
        y = full_df["attack_type"].astype(str).values

        # Strict Featurization Ordering: split BEFORE fitting scaler
        X_train_raw, X_test_raw, y_train, y_test = train_test_split(
            X_df.values,
            y,
            test_size=0.25,
            random_state=random_state,
            stratify=y,
        )

        scaler = RobustScaler()
        X_train = scaler.fit_transform(X_train_raw)
        X_test = scaler.transform(X_test_raw)

        # Candidate model comparison
        candidates = {
            "RandomForestClassifier": RandomForestClassifier(
                n_estimators=180,
                max_depth=14,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=random_state,
                n_jobs=-1,
            ),
            "ExtraTreesClassifier": ExtraTreesClassifier(
                n_estimators=180,
                max_depth=16,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=random_state,
                n_jobs=-1,
            ),
        }

        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=random_state)
        comparison: Dict[str, Dict[str, float]] = {}
        best_name = None
        best_model = None
        best_score = -1.0

        for name, clf in candidates.items():
            cv_scores = cross_val_score(clf, X_train, y_train, cv=cv, scoring="f1_macro", n_jobs=-1)
            clf.fit(X_train, y_train)
            y_pred_cand = clf.predict(X_test)
            test_acc = float(accuracy_score(y_test, y_pred_cand))
            test_macro_f1 = float(f1_score(y_test, y_pred_cand, average="macro", zero_division=0))
            comparison[name] = {
                "cv_macro_f1_mean": round(float(cv_scores.mean()), 4),
                "cv_macro_f1_std": round(float(cv_scores.std()), 4),
                "test_accuracy": round(test_acc, 4),
                "test_macro_f1": round(test_macro_f1, 4),
            }
            if test_macro_f1 > best_score:
                best_score = test_macro_f1
                best_name = name
                best_model = clf

        assert best_model is not None and best_name is not None
        if hasattr(best_model, "n_jobs"):
            best_model.n_jobs = 1  # Avoid threadpool overhead on real-time single-flow inference
        classes = list(best_model.classes_)
        y_pred = best_model.predict(X_test)

        accuracy = float(accuracy_score(y_test, y_pred))
        macro_f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))
        weighted_f1 = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))
        prec, rec, f1s, supp = precision_recall_fscore_support(y_test, y_pred, labels=classes, zero_division=0)

        per_class_metrics = []
        for idx, cls_name in enumerate(classes):
            meta = THREAT_CATALOG.get(cls_name, {})
            per_class_metrics.append({
                "attack_type": cls_name,
                "label": meta.get("label", cls_name),
                "mitre_id": meta.get("mitre_id", "NONE"),
                "mitre_tactic": meta.get("mitre_tactic", "Unknown"),
                "precision": round(float(prec[idx]), 4),
                "recall": round(float(rec[idx]), 4),
                "f1_score": round(float(f1s[idx]), 4),
                "support": int(supp[idx]),
            })

        cm = confusion_matrix(y_test, y_pred, labels=classes).tolist()

        # Feature importances
        raw_imp = getattr(best_model, "feature_importances_", np.zeros(len(CLASSIFIER_FEATURE_COLUMNS)))
        importances = sorted(
            [
                {"feature": col, "importance": round(float(val), 4)}
                for col, val in zip(CLASSIFIER_FEATURE_COLUMNS, raw_imp)
            ],
            key=lambda x: x["importance"],
            reverse=True,
        )

        # Compute benign baseline stats from training split only (no leakage!)
        benign_mask = y_train == "BENIGN_NORMAL"
        baseline_stats = dict(BASELINE_FEATURE_STATS)
        if np.any(benign_mask):
            benign_df = pd.DataFrame(X_train_raw[benign_mask], columns=CLASSIFIER_FEATURE_COLUMNS)
            for feat_key in ["packet_count", "byte_count", "duration", "packets_per_sec", "bytes_per_sec", "bytes_per_packet", "destination_port", "source_port"]:
                vals = benign_df[feat_key].values
                med = float(np.median(vals))
                q75, q25 = np.percentile(vals, [75, 25])
                iqr = float(q75 - q25)
                if iqr < 1e-6:
                    iqr = max(abs(med) * 0.25, 1.0)
                baseline_stats[feat_key] = {
                    **BASELINE_FEATURE_STATS[feat_key],
                    "median": round(med, 4),
                    "iqr": round(iqr, 4),
                }

        trained_at = datetime.utcnow().isoformat() + "Z"
        metrics_payload = {
            "selected_model": best_name,
            "model_comparison": comparison,
            "accuracy": round(accuracy, 4),
            "macro_f1": round(macro_f1, 4),
            "weighted_f1": round(weighted_f1, 4),
            "total_samples": int(len(X_df)),
            "csv_scenario_samples": int(csv_rows),
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "missing_values_handled": missing_before,
            "feature_count": len(CLASSIFIER_FEATURE_COLUMNS),
            "per_class": per_class_metrics,
            "confusion_matrix": {"labels": classes, "matrix": cm},
        }

        self.model = best_model
        self.scaler = scaler
        self.classes = classes
        self.model_name = best_name
        self.metrics = metrics_payload
        self.feature_importances = importances
        self.baseline_stats = baseline_stats
        self.trained_at = trained_at
        self.is_ready = True

        if save_artifact:
            os.makedirs(self.artifacts_dir, exist_ok=True)
            joblib.dump(
                {
                    "model": best_model,
                    "scaler": scaler,
                    "classes": classes,
                    "feature_columns": CLASSIFIER_FEATURE_COLUMNS,
                    "model_name": best_name,
                    "model_version": self.model_version,
                    "metrics": metrics_payload,
                    "feature_importances": importances,
                    "baseline_stats": baseline_stats,
                    "trained_at": trained_at,
                },
                self.artifact_path,
            )
            logger.info(
                f"[THREAT CLF] Trained & saved {best_name} to {self.artifact_path} "
                f"(Accuracy={accuracy:.4f}, Macro-F1={macro_f1:.4f})"
            )

        return self.get_status()

    def compute_feature_attributions(self, flow: Dict[str, Any], top_k: int = 6) -> List[Dict[str, Any]]:
        """
        Computes per-flow robust deviation attributions across behavioral features
        against the benign baseline distribution so analysts can see WHY a flow was flagged.
        """
        feat_row = build_classifier_feature_row(flow)
        raw_attributions: List[Dict[str, Any]] = []

        inspect_keys = [
            "packet_count",
            "byte_count",
            "duration",
            "packets_per_sec",
            "bytes_per_sec",
            "bytes_per_packet",
            "destination_port",
            "source_port",
        ]

        for key in inspect_keys:
            stat = self.baseline_stats.get(key, BASELINE_FEATURE_STATS[key])
            val = float(feat_row[key])
            med = float(stat["median"])
            iqr = max(float(stat["iqr"]), 1e-3)

            # Log-damped z-score for heavy-tailed network volume/rate features
            if key in ("byte_count", "bytes_per_sec", "packet_count", "packets_per_sec", "duration"):
                signed_dev = (math.log1p(max(val, 0.0)) - math.log1p(max(med, 0.0))) / max(
                    math.log1p(iqr + abs(med)) - math.log1p(max(med, 0.0)), 0.35
                )
            else:
                signed_dev = (val - med) / iqr

            abs_dev = min(abs(signed_dev), 12.0)
            if signed_dev > 1.2:
                direction = "ELEVATED"
                reason = f"{stat['label']} ({val:,.2f} {stat['unit']}) is significantly above normal baseline ({med:,.2f})"
            elif signed_dev < -1.2:
                direction = "SUPPRESSED"
                reason = f"{stat['label']} ({val:,.2f} {stat['unit']}) is unusually low vs baseline ({med:,.2f})"
            else:
                direction = "TYPICAL"
                reason = f"{stat['label']} ({val:,.2f} {stat['unit']}) is within normal baseline range"

            raw_attributions.append({
                "feature": key,
                "label": stat["label"],
                "value": round(val, 3),
                "baseline_median": round(med, 3),
                "unit": stat["unit"],
                "deviation_sigma": round(float(signed_dev), 2),
                "magnitude": round(float(abs_dev), 3),
                "direction": direction,
                "reason": reason,
            })

        # Add protocol/scope categorical signal if ICMP
        if feat_row["is_icmp"] > 0.5:
            raw_attributions.append({
                "feature": "protocol",
                "label": "Protocol (ICMP)",
                "value": 1.0,
                "baseline_median": 0.0,
                "unit": "ICMP",
                "deviation_sigma": 4.5,
                "magnitude": 4.5,
                "direction": "ELEVATED",
                "reason": "ICMP protocol observed (rare vs normal TCP/UDP baseline; check payload size for tunneling)",
            })

        raw_attributions.sort(key=lambda x: x["magnitude"], reverse=True)
        top_items = raw_attributions[:top_k]
        total_mag = sum(item["magnitude"] for item in top_items) or 1.0

        for item in top_items:
            item["impact_pct"] = round((item["magnitude"] / total_mag) * 100.0, 1)

        return top_items

    def classify_flow(
        self,
        flow: Dict[str, Any],
        anomaly_score: Optional[float] = None,
        threshold: float = 0.6176,
        resolve_dns: bool = False,
    ) -> Dict[str, Any]:
        """
        Hybrid Threat Intelligence Classification:
        Combines supervised multi-class classifier + unsupervised Isolation Forest score
        + IP/Port Threat Intelligence enrichment + Feature Attribution explainability.
        """
        if not self.is_ready or self.model is None or self.scaler is None:
            self._load_or_bootstrap()

        feat_row = build_classifier_feature_row(flow)
        X = np.array([[feat_row[col] for col in CLASSIFIER_FEATURE_COLUMNS]], dtype=np.float64)
        X_scaled = self.scaler.transform(X)

        probs = self.model.predict_proba(X_scaled)[0]
        ranked_indices = np.argsort(probs)[::-1]

        top_predictions = []
        for idx in ranked_indices[:3]:
            cls_name = self.classes[idx]
            meta = THREAT_CATALOG.get(cls_name, THREAT_CATALOG["ZERO_DAY_ANOMALY"])
            top_predictions.append({
                "attack_type": cls_name,
                "label": meta["label"],
                "mitre_id": meta["mitre_id"],
                "confidence": round(float(probs[idx]), 4),
            })

        best_idx = ranked_indices[0]
        predicted_class = self.classes[best_idx]
        confidence = float(probs[best_idx])

        # Second-best attack class in case BENIGN_NORMAL narrowly won on an Isolation Forest anomaly
        second_attack = None
        second_conf = 0.0
        for idx in ranked_indices:
            if self.classes[idx] != "BENIGN_NORMAL":
                second_attack = self.classes[idx]
                second_conf = float(probs[idx])
                break

        is_if_anomalous = anomaly_score is not None and anomaly_score >= threshold

        # Hybrid Fusion Logic
        detection_source = "HYBRID_ENSEMBLE"
        if predicted_class == "BENIGN_NORMAL":
            if is_if_anomalous:
                if second_attack and second_conf >= 0.25:
                    final_class = second_attack
                    final_conf = second_conf
                    detection_source = "ISOLATION_FOREST_ASSISTED"
                else:
                    final_class = "ZERO_DAY_ANOMALY"
                    final_conf = min(0.95, max(0.55, float(anomaly_score or 0.65)))
                    detection_source = "UNSUPERVISED_ZERO_DAY"
            else:
                final_class = "BENIGN_NORMAL"
                final_conf = confidence
                detection_source = "BASELINE_CONFIRMED"
        else:
            if confidence >= 0.45 or (is_if_anomalous and confidence >= 0.30):
                final_class = predicted_class
                final_conf = confidence
                detection_source = "HYBRID_CONFIRMED" if is_if_anomalous else "SUPERVISED_CLASSIFIER"
            elif is_if_anomalous:
                final_class = "ZERO_DAY_ANOMALY"
                final_conf = min(0.95, float(anomaly_score or 0.65))
                detection_source = "UNSUPERVISED_ZERO_DAY"
            else:
                final_class = "BENIGN_NORMAL"
                final_conf = 1.0 - confidence
                detection_source = "BASELINE_CONFIRMED"

        meta = THREAT_CATALOG.get(final_class, THREAT_CATALOG["ZERO_DAY_ANOMALY"])

        # Enrich with IP & Port Threat Intel
        ip_intel = threat_intel_service.enrich_flow(
            source_ip=str(flow.get("source_ip", flow.get("src_ip", "")) or ""),
            destination_ip=str(flow.get("destination_ip", flow.get("dst_ip", "")) or ""),
            source_port=int(flow.get("source_port", flow.get("src_port", 0)) or 0),
            destination_port=int(flow.get("destination_port", flow.get("dst_port", 0)) or 0),
            protocol=str(flow.get("protocol", "TCP") or "TCP"),
            resolve_dns=resolve_dns,
        )

        # Composite Risk Score (0 - 100)
        if final_class == "BENIGN_NORMAL":
            base_score = (float(anomaly_score or 0.35) * 35.0)
            intel_factor = ip_intel["intel_risk_score"] * 0.15
            risk_score = int(min(39, max(2, round(base_score + intel_factor))))
        else:
            if_component = min(1.0, float(anomaly_score or 0.72)) * 40.0
            clf_component = (meta["risk_weight"] * 0.5 + final_conf * 0.5) * 45.0
            intel_component = (ip_intel["intel_risk_score"] / 100.0) * 15.0
            risk_score = int(min(100, max(42, round(if_component + clf_component + intel_component))))

        attributions = self.compute_feature_attributions(flow, top_k=6)

        # Build rich analyst explanation
        top_drivers = [a["label"] for a in attributions[:2] if a["direction"] != "TYPICAL"]
        driver_text = f" Primary drivers: {', '.join(top_drivers)}." if top_drivers else ""
        if final_class == "BENIGN_NORMAL":
            narrative = f"Flow matches normal baseline behavior ({final_conf * 100:.1f}% confidence)."
        else:
            narrative = (
                f"Classified as {meta['label']} ({meta['mitre_id']} — {meta['mitre_tactic']}) "
                f"with {final_conf * 100:.1f}% confidence (Risk {risk_score}/100). "
                f"{meta['description']}{driver_text}"
            )

        return {
            "attack_type": final_class,
            "attack_label": meta["label"],
            "mitre_id": meta["mitre_id"],
            "mitre_tactic": meta["mitre_tactic"],
            "mitre_technique": meta["mitre_technique"],
            "confidence": round(final_conf, 4),
            "risk_score": risk_score,
            "recommended_severity": meta["base_severity"],
            "detection_source": detection_source,
            "description": meta["description"],
            "narrative": narrative,
            "remediation_steps": meta["remediation"],
            "top_predictions": top_predictions,
            "feature_attributions": attributions,
            "ip_intel": ip_intel,
            "classifier_version": self.model_version,
        }

    def get_status(self) -> Dict[str, Any]:
        return {
            "status": "READY" if self.is_ready else "NOT_READY",
            "is_ready": self.is_ready,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "artifact_path": str(self.artifact_path),
            "trained_at": self.trained_at,
            "classes": self.classes,
            "class_count": len(self.classes),
            "feature_columns": CLASSIFIER_FEATURE_COLUMNS,
            "feature_importances": self.feature_importances,
            "metrics": self.metrics,
            "catalog": THREAT_CATALOG,
        }


# Singleton instance
threat_classifier_service = ThreatClassifierService()
