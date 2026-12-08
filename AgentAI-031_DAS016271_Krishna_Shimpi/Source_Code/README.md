# SentinelAI SOC — AI-Powered Cybersecurity Management Platform (AgentAI-031)

A portable, end-to-end AI-powered Security Operations Center (SOC) platform that ingests multi-source security telemetry, normalizes events into an ECS-style schema, enriches them with Threat Intelligence IOCs, correlates attacks via graph connected components, detects threats using a hybrid ML model (`IsolationForest + XGBoost`), explains severity with `SHAP`, generates response playbooks and CISO briefings via GenAI (`ChatOpenAI` with automatic deterministic offline fallback), and delivers an interactive 10-tab Streamlit SOC dashboard with RBAC.

---

## 1. Quick Start & Portable Setup

### Prerequisites
- Python 3.10+ (tested on Python 3.12)

### Installation & First Run
```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Optional: Configure OpenAI API key (platform runs seamlessly offline if omitted)
copy .env.example .env

# 4. Generate 90-day datasets, train ML models, run correlation & evaluations
python run_setup.py

# 5. Launch the 10-tab Streamlit SOC Dashboard
streamlit run app.py
```

---

## 2. Project Structure

```text
├── app.py                     # 10-tab Streamlit SOC Dashboard with RBAC & Live Simulator
├── run_setup.py               # One-command pipeline + evaluation + chart runner
├── requirements.txt           # Python dependencies
├── .env.example               # Template for optional OPENAI_API_KEY
├── config/severity.json       # Configurable severity weights, bands, SLA targets, thresholds
├── data/                      # Generated CSVs + events_normalized.parquet
├── models/                    # Persisted IsolationForest, XGBoost, Scaler, SHAP Severity models
├── output/                    # Enriched events, scored incidents, charts, CISO PDF, eval JSON
├── playbooks/                 # Auto-generated 7-section incident response playbooks
├── logs/                      # Immutable audit_log.csv and genai_log.csv
└── src/
    ├── config.py              # Portable path & environment resolution
    ├── data_generator.py      # 90-day synthetic dataset generator (100K+ events, 90 campaigns)
    ├── normalizer.py          # 5 source adapters -> ECS schema
    ├── threat_intel.py        # IP, domain suffix, hash, and CIDR IOC matcher
    ├── correlator.py          # NetworkX connected-components correlation engine
    ├── anomaly_detector.py    # Hybrid IsolationForest + XGBoost anomaly detector
    ├── severity_scorer.py     # Contextual severity scorer (0-100) + SHAP drivers
    ├── vuln_manager.py        # CVSS + asset criticality + exploit priority scoring
    ├── phishing_analytics.py  # Campaign, department risk score & repeat clicker analytics
    ├── compliance.py          # ISO 27001, SOC 2, NIST CSF mapping + remediation
    ├── genai_engine.py        # ChatOpenAI + offline fallback (summaries, playbooks, CISO PDF)
    ├── sla_audit.py           # Severity-based SLA tracking, auto-escalation & audit log
    ├── pipeline.py            # Full orchestrator, live 100-event streamer, What-If simulator
    └── evaluator.py           # Precision/Recall, correlation, MTTD/MTTR/FP, edge cases & charts
```

---

## 3. Data Schema (`/data/`)

| Dataset | Records | Key Columns |
|---|---|---|
| `assets.csv` | 200 | `asset_id, hostname, type, owner, department, criticality, os, ip, location` |
| `users.csv` | 300 | `user_id, name, dept, role, privilege_level, mfa_enabled, last_login` |
| `events.csv` | 100,470+ | `event_id, timestamp, source, event_type, src_ip, dst_ip, user, host, action, bytes, severity, raw` |
| `alerts.csv` | 520 | `alert_id, event_id, timestamp, source, rule_name, severity, user, host, src_ip, true_positive, attack_type, campaign_id, expert_severity_score, expert_severity_band` |
| `vulnerabilities.csv` | 300 | `cve_id, description, cvss_score, affected_assets, exploit_available, patch_available, published_date, patched` |
| `phishing_campaigns.csv` | 3,000 | `campaign_id, campaign_name, sent_date, user_id, user_name, dept, sent, opened, clicked, reported` |
| `threat_intel.csv` | 500 | `ioc_id, type (IP/domain/hash/cidr), value, source, confidence, threat_actor, first_seen` |

---

## 4. Normalized ECS Event Schema

Five source adapters (`FirewallAdapter`, `EndpointAdapter`, `IdentityAdapter`, `CloudAdapter`, `EmailAdapter`) normalize raw telemetry into UTC timestamps and a unified taxonomy (`login`, `logout`, `file_access`, `network_connection`, `process_execution`, `email_sent`) stored in `data/events_normalized.parquet`:

```json
{
  "event_id": "EVT-000001",
  "timestamp": "2026-12-08T14:22:10Z",
  "source": "Identity",
  "event_type": "login:login_failed",
  "src_ip": "185.220.14.22",
  "dst_ip": "10.10.1.5",
  "user": "USR-0042",
  "host": "srv-fin-005.corp.local",
  "asset_id": "AST-0005",
  "action": "login",
  "severity": "High",
  "bytes": 512,
  "raw": "{\"geo\": \"RU\", \"new_device\": true, \"geo_velocity_kmh\": 4200}"
}
```

---

## 5. Correlation Rules & Severity Scoring

- **Graph Correlation (`src/correlator.py`)**: Candidate events (`risk_score >= threshold` OR `ioc_match == True` OR `severity == Critical` OR high-risk behavioral flags) are modeled as graph nodes. Edges connect events sharing the same `user`, `host`, or `src_ip` within a configurable sliding window (default **15 minutes**). NetworkX connected components form incident candidates ranked by event count, max severity, IOC hits, and max risk score.
- **Severity Formula (`config/severity.json`)**:
  `severity = 0.30 * anomaly_score + 0.20 * asset_criticality + 0.15 * privilege_level + 0.20 * ioc_match + 0.15 * historical_pattern` (scaled 0–100, blended with an XGBoost expert-severity regressor and explained via SHAP).
- **SLA Targets**: Critical = **15 min**, High = **60 min**, Medium = **240 min**, Low = **1440 min** with automatic breach escalation.

---

## 6. Playbook Catalog (`/playbooks/`)

Each playbook contains 7 structured sections *(Detection, Triage Steps, Containment Actions with Human Confirmation, Investigation Queries, Remediation, Post-Incident, Communication)*:
1. `playbooks/account_takeover.md`
2. `playbooks/lateral_movement.md`
3. `playbooks/data_exfiltration.md`
4. `playbooks/phishing.md`
5. `playbooks/ransomware.md`
6. `playbooks/ddos.md`

---

## 7. Role-Based Access Control (RBAC)

| Role | Permitted Views & Actions |
|---|---|
| **SOC Analyst** | Dashboard, Event Stream, Alerts, Own Incident Queue, Masked Threat Intel |
| **Incident Responder** | Dashboard, Event Stream, Alerts, All Incidents & Playbooks, Full Threat Intel + IOC Rescore, Vulnerabilities |
| **CISO** | Executive Dashboard, All Incidents, Vulnerabilities, Phishing, Compliance, CISO Reports & PDF Export |
| **Admin** | All 10 Tabs including What-If Simulator, Severity/SLA Config, Retrain Pipeline, Audit & GenAI Logs |
