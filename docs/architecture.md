# NEXUS-NDR — System Architecture & Design Specification

## 1. System Overview
**NEXUS-NDR** (Network Detection and Response) is a specialized security operations platform designed to baseline historical network traffic, identify deviations in real-time using unsupervised machine learning, quantify behavioral risk, and empower security analysts with an investigation and response console.

```
       [ Network Flow Data / CSV / PCAP-Derived Events ]
                               │
                               ▼
                   ┌───────────────────────┐
                   │  Data Ingestion Engine │
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │ Feature Extraction &  │
                   │ Preprocessing Pipeline│
                   └───────────┬───────────┘
                               │
                ┌──────────────┴──────────────┐
                ▼                             ▼
    ┌───────────────────────┐     ┌───────────────────────┐
    │ Normal Baseline Model │     │ Isolation Forest ML   │
    │  (Historical Stats)   │     │   Anomaly Detector    │
    └───────────┬───────────┘     └───────────┬───────────┘
                │                             │
                └──────────────┬──────────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │ Risk & Severity Engine│ (Threshold Evaluation)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │ Alert Correlator & DB │ (PostgreSQL / SQLAlchemy)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │  FastAPI REST Service │ (OpenAPI Documentation)
                   └───────────┬───────────┘
                               │
                               ▼
                   ┌───────────────────────┐
                   │ SOC Terminal Frontend │ (React, TS, Tailwind)
                   └───────────────────────┘
```

---

## 2. Component Design & Responsibilities

### 2.1 Data Ingestion & Preprocessing
- **Source Ingestion**: Parses network flow records (NetFlow v9/IPFIX and Zeek-style flow records represented as CSV/JSON).
- **Validation**: Sanitizes IP addresses (IPv4/IPv6 compliance), validates port bounds (0–65535), ensures positive flow durations and packet/byte counts.
- **Normalization**: Translates protocol names into standardized representations (TCP, UDP, ICMP), computes directionality (Internal vs. External based on RFC 1918 ranges).

### 2.2 Feature Engineering
The feature extractor translates raw flows into numerical vectors:
1. `packet_count`: Total packets transferred.
2. `byte_count`: Total volume transferred.
3. `duration_ms`: Duration of connection.
4. `bytes_per_sec`: Byte rate ($\text{byte\_count} / (\text{duration\_ms}/1000 + \epsilon)$).
5. `packets_per_sec`: Packet rate.
6. `avg_packet_size`: $\text{byte\_count} / \text{packet\_count}$.
7. `is_external`: Boolean indicating destination IP is outside internal subnets.
8. `port_type`: Categorical binning (Well-Known: 0–1023, Registered: 1024–49151, Ephemeral: 49152–65535).
9. `protocol_type`: One-hot encoded TCP, UDP, ICMP, OTHER.
10. `conn_frequency_window`: Rolling count of connections from device in 5-minute sliding window.

### 2.3 Baseline & ML Anomaly Detection Engine
- **Baseline Modeler**: Aggregates normal device communication profiles (typical destination subnets, typical active hours, median byte counts, common protocols).
- **Unsupervised Anomaly Model**: Isolation Forest algorithm.
  - Generates recursive isolation splits. Anomalies isolate with significantly shorter path lengths in trees.
  - Normalizes raw decision scores to a calibrated probability metric $S \in [0.0, 1.0]$.
  - Separates Training, Validation, and Test data to avoid leakage.
- **Explainability**: Identifies which feature contributed most to anomalous score by computing delta against feature baseline distribution.

### 2.4 Risk & Severity Engine
Maps continuous anomaly scores $S$ to actionable security operations severities:
- $S < 0.60 \implies$ **NORMAL** (Log event only, no alert).
- $0.60 \le S < 0.75 \implies$ **LOW** (Minor deviation from baseline profile).
- $0.75 \le S < 0.85 \implies$ **MEDIUM** (Noticeable volumetric or protocol deviation).
- $0.85 \le S < 0.93 \implies$ **HIGH** (Unfamiliar external communication or large egress transfer).
- $S \ge 0.93 \implies$ **CRITICAL** (Severe multi-factor behavioral anomaly, immediate SOC triage required).

The sensitivity threshold (default $0.65$) is configurable at runtime via API.

### 2.5 Alert Subsystem & State Management
Alerts follow a strict SOC incident lifecycle:
- `OPEN`: Newly generated alert awaiting analyst review.
- `INVESTIGATING`: Analyst active triage in progress.
- `RESOLVED`: Threat mitigated or validated incident closed.
- `FALSE_POSITIVE`: Benign behavioral anomaly flagged for baseline adjustment.

---

## 3. Database Schema Specification (Relational)

### `devices`
| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | VARCHAR(36) | PRIMARY KEY | Unique UUID or Device Identifier |
| `ip_address` | VARCHAR(45) | UNIQUE, NOT NULL | IPv4/IPv6 device address |
| `mac_address` | VARCHAR(17) | NULLABLE | Hardware MAC address |
| `hostname` | VARCHAR(128) | NOT NULL | Device hostname (e.g. IoT-07, PC-21) |
| `device_type` | VARCHAR(64) | NOT NULL | Device classification |
| `first_seen` | TIMESTAMP WITH TIME ZONE | NOT NULL | Initial discovery timestamp |
| `last_seen` | TIMESTAMP WITH TIME ZONE | NOT NULL | Most recent communication timestamp |
| `risk_score` | FLOAT | DEFAULT 0.0 | Normalized device aggregate risk |
| `anomaly_count` | INTEGER | DEFAULT 0 | Historical anomalies triggered |
| `status` | VARCHAR(32) | DEFAULT 'ACTIVE' | ACTIVE, ISOLATED, INVESTIGATING |

### `network_events`
| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | VARCHAR(36) | PRIMARY KEY | Event UUID |
| `timestamp` | TIMESTAMP WITH TIME ZONE | INDEX, NOT NULL | Flow event occurrence |
| `source_device_id` | VARCHAR(36) | FK(devices.id) | Source device |
| `source_ip` | VARCHAR(45) | NOT NULL | Source IP |
| `destination_ip` | VARCHAR(45) | NOT NULL | Destination IP |
| `source_port` | INTEGER | NOT NULL | Source port (0–65535) |
| `destination_port` | INTEGER | NOT NULL | Destination port (0–65535) |
| `protocol` | VARCHAR(16) | NOT NULL | TCP, UDP, ICMP |
| `packet_count` | INTEGER | NOT NULL | Packet count |
| `byte_count` | BIGINT | NOT NULL | Byte count |
| `duration_ms` | FLOAT | NOT NULL | Connection duration |
| `is_external` | BOOLEAN | NOT NULL | External communication indicator |

### `anomalies`
| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | VARCHAR(36) | PRIMARY KEY | Anomaly UUID |
| `event_id` | VARCHAR(36) | FK(network_events.id) | Linked flow record |
| `device_id` | VARCHAR(36) | FK(devices.id) | Culprit device |
| `timestamp` | TIMESTAMP WITH TIME ZONE | NOT NULL | Detection timestamp |
| `anomaly_score` | FLOAT | NOT NULL | Model score (0.00 – 1.00) |
| `severity` | VARCHAR(16) | NOT NULL | LOW, MEDIUM, HIGH, CRITICAL |
| `model_version` | VARCHAR(32) | NOT NULL | Model version used |
| `features_snapshot`| JSON / JSONB | NOT NULL | Extracted feature vector |
| `deviation_factors`| JSON / JSONB | NOT NULL | Key anomalous delta features |

### `alerts`
| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | VARCHAR(32) | PRIMARY KEY | Incident ID (e.g. ALT-2026-0042) |
| `anomaly_id` | VARCHAR(36) | FK(anomalies.id) | Originating anomaly |
| `device_id` | VARCHAR(36) | FK(devices.id) | Target device |
| `timestamp` | TIMESTAMP WITH TIME ZONE | NOT NULL | Alert creation timestamp |
| `severity` | VARCHAR(16) | NOT NULL | LOW, MEDIUM, HIGH, CRITICAL |
| `status` | VARCHAR(32) | NOT NULL | OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE |
| `title` | VARCHAR(255) | NOT NULL | Brief summary |
| `summary` | TEXT | NOT NULL | Detailed incident explanation |
| `observed_behavior`| TEXT | NOT NULL | What the device did |
| `baseline_behavior`| TEXT | NOT NULL | Normal expected behavior |
| `assigned_analyst` | VARCHAR(64) | NULLABLE | Triage owner |
| `analyst_notes` | TEXT | NULLABLE | Investigation log |
| `resolved_at` | TIMESTAMP WITH TIME ZONE | NULLABLE | Resolution time |

### `model_configs`
| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY | Configuration ID |
| `model_name` | VARCHAR(64) | NOT NULL | IsolationForest-NDR |
| `model_version` | VARCHAR(32) | NOT NULL | Semantic version |
| `algorithm` | VARCHAR(64) | NOT NULL | Algorithm identifier |
| `contamination_rate`| FLOAT | NOT NULL | Contamination ratio (e.g. 0.03) |
| `sensitivity_threshold`| FLOAT | NOT NULL | Decision boundary (e.g. 0.65) |
| `trained_at` | TIMESTAMP WITH TIME ZONE | NOT NULL | Model training timestamp |
| `training_sample_count`| INTEGER | NOT NULL | Number of samples in baseline |
| `feature_list` | JSON / JSONB | NOT NULL | Feature list |
| `is_active` | BOOLEAN | NOT NULL | Active production indicator |

---

## 4. UI/UX Design System: Monochrome Terminal Aesthetic

### 4.1 Color Tokens
- **Background Primary**: `#09090B` (Jet Black)
- **Background Surface / Cards**: `#121214` (Deep Charcoal)
- **Borders**: `#27272A` (Hairline zinc border)
- **Primary Text**: `#F4F4F5` (Crisp white)
- **Secondary Text / Muted**: `#A1A1AA` (Medium zinc gray)
- **Status Accents** (Used strictly for security signals):
  - Normal / Info: `#71717A` (Muted Zinc) / `#F4F4F5`
  - Online / System OK: `#22C55E` (Subtle Emerald)
  - Warning / Medium: `#EAB308` (Subtle Amber)
  - Critical / High Anomaly: `#EF4444` (Vibrant Crimson)

### 4.2 Typography
- Headings & Labels: `Inter`, system sans-serif (tracking-tight, uppercase subheaders).
- Data, Metrics, Code, Tables & CLI: `JetBrains Mono`, `Consolas`, monospace.

### 4.3 Interactive SOC CLI Panel
An integrated bottom terminal drawer executable via keyboard shortcut (`` ` `` or `Ctrl+\``) or header button `[$ _]` supporting:
- `nexus status` — Health of backend, database, AI model, and ingested event count.
- `nexus inspect <device_id_or_ip>` — Deep-dive behavioral snapshot of device.
- `nexus alerts --severity=HIGH` — Immediate triage listing.
- `nexus sim-anomaly` — Live trigger of simulated novel anomaly for demonstration.
- `nexus retrain` — Triggers ML baseline model recalculation.
