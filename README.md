# NEXUS-NDR
### AI-Based Network Anomaly Detection & Response

NEXUS-NDR is a production-grade Network Detection and Response (NDR) platform designed for modern Security Operations Centers (SOC). It models baseline normal network flow behaviors across monitored devices, detects behavioral anomalies using unsupervised Machine Learning (Isolation Forest), calculates multi-factor risk scores, and equips security analysts with an investigation and alert triage console.

---

## Key Capabilities

- **Zero-Signature Behavioral Anomaly Detection**: Detects previously unseen deviations without requiring hardcoded threat signatures.
- **Explainable Anomaly Scoring**: Provides feature deviation deltas (e.g. byte volume surge, unusual protocol, unexpected external destination).
- **Multi-Factor Risk & Severity Engine**: Maps continuous anomaly probability to calibrated SOC severities (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **SOC Analyst Investigation Console**: Complete investigation dossier with timeline view, baseline vs. observed traffic charts, and alert status triage.
- **Embedded Terminal CLI**: Interactive terminal emulator panel supporting `nexus status`, `nexus inspect`, `nexus alerts`, and simulation triggers.
- **Monochrome Terminal Design System**: Professional black-and-white minimalist SOC aesthetic with purposeful security signal colors.

---

## Architecture At A Glance

```
Network Traffic (Flow/CSV)
           │
           ▼
    Data Ingestion
           │
           ▼
 Feature Extraction
           │
     ┌─────┴─────┐
     ▼           ▼
  Normal      Isolation
 Baseline     Forest ML
     └─────┬─────┘
           ▼
     Risk Engine
           │
           ▼
    Alert Generation
           │
           ▼
  PostgreSQL / SQLite
           │
           ▼
     FastAPI REST
           │
           ▼
  React + TS Dashboard
```

---

## Directory Structure

```
nexus-ndr/
├── backend/                  # FastAPI REST API & Machine Learning engine
│   ├── app/
│   │   ├── api/              # REST endpoints (Dashboard, Alerts, Devices, Model, etc.)
│   │   ├── core/             # Settings, DB session, security, logging
│   │   ├── ml/               # Feature extractor, baseline modeler, detector, simulator
│   │   ├── models/           # SQLAlchemy 2.0 ORM models
│   │   ├── schemas/          # Pydantic validation schemas
│   │   └── services/         # Ingestion, alert management, device services
│   ├── data/                 # Sample traffic datasets
│   ├── tests/                # Automated pytest suite
│   ├── requirements.txt
│   └── .env.example
├── frontend/                 # React 18 + TypeScript + Tailwind CSS UI
│   ├── src/
│   │   ├── components/       # Layout, monochrome charts, terminal CLI drawer
│   │   ├── pages/            # 7 Core SOC views (Dashboard, Alerts, Investigation, etc.)
│   │   ├── services/         # Typed API clients
│   │   └── styles/           # Terminal theme design tokens
├── docker/                   # Container orchestration (Dockerfile & docker-compose.yml)
└── docs/                     # Full technical specifications & architecture
```

---

## Development Status

- [x] **Phase 1: Architecture & Foundation**
- [ ] **Phase 2: Ingestion & Feature Engineering Pipeline**
- [ ] **Phase 3: Machine Learning Anomaly Detection & Baseline Engine**
- [ ] **Phase 4: Backend REST API & Database Services**
- [ ] **Phase 5: Frontend SOC Terminal Interface**
- [ ] **Phase 6: End-to-End Testing & Simulated Novel Anomaly Demonstration**
