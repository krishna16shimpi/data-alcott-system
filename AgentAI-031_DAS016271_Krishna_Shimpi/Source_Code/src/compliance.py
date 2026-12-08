"""Compliance Mapping Module: ISO 27001 Annex A, SOC 2 TSC, and NIST CSF."""

from __future__ import annotations

import pandas as pd

from src.config import OUTPUT_DIR

BASE_CONTROLS = [
    {
        "control_id": "CTRL-01",
        "control_name": "Multi-Factor Authentication (MFA) Enforcement",
        "iso_27001": "A.8.5 Secure Authentication",
        "soc_2": "CC6.1 Logical Access Controls",
        "nist_csf": "PR.AC-7 Identity & Access",
        "status": "Partial",
        "evidence_link": "data/users.csv (mfa_enabled column)",
        "gap": "Standard users have ~78% MFA coverage; 22% of non-admin accounts lack MFA enforcement.",
    },
    {
        "control_id": "CTRL-02",
        "control_name": "Centralized Multi-Source Security Logging",
        "iso_27001": "A.8.15 Logging",
        "soc_2": "CC7.2 System Monitoring",
        "nist_csf": "DE.AE-3 Event Data Aggregation",
        "status": "Implemented",
        "evidence_link": "data/events_normalized.parquet (5 ECS sources)",
        "gap": "None - all 5 telemetry sources normalized to ECS schema.",
    },
    {
        "control_id": "CTRL-03",
        "control_name": "Automated Anomaly & Threat Detection",
        "iso_27001": "A.8.16 Monitoring Activities",
        "soc_2": "CC7.2 Anomaly Detection",
        "nist_csf": "DE.CM-1 Network & Endpoint Monitoring",
        "status": "Implemented",
        "evidence_link": "models/xgboost_detector.joblib & isolation_forest.joblib",
        "gap": "None - hybrid ML risk scoring active with continuous precision/recall monitoring.",
    },
    {
        "control_id": "CTRL-04",
        "control_name": "Threat Intelligence & IOC Enrichment",
        "iso_27001": "A.5.7 Threat Intelligence",
        "soc_2": "CC7.1 Threat Vulnerability Monitoring",
        "nist_csf": "DE.DP-4 Threat Intelligence Sharing",
        "status": "Implemented",
        "evidence_link": "output/enriched_events.parquet",
        "gap": "None - IP, domain suffix, hash, and CIDR feeds checked on ingestion.",
    },
    {
        "control_id": "CTRL-05",
        "control_name": "Vulnerability & Patch Management SLA",
        "iso_27001": "A.8.8 Technical Vulnerability Management",
        "soc_2": "CC7.1 Vulnerability Remediation",
        "nist_csf": "ID.RA-1 Asset Vulnerabilities Identified",
        "status": "Partial",
        "evidence_link": "output/vuln_priorities.csv",
        "gap": "Critical CVEs with public exploits remain unpatched on select production DB assets.",
    },
    {
        "control_id": "CTRL-06",
        "control_name": "Incident Correlation & Response Playbooks",
        "iso_27001": "A.5.24 Incident Management Planning",
        "soc_2": "CC7.4 Incident Response Execution",
        "nist_csf": "RS.RP-1 Response Plan Executed",
        "status": "Implemented",
        "evidence_link": "playbooks/*.md & output/incidents_scored.csv",
        "gap": "None - graph correlation and 7-section GenAI playbooks operational.",
    },
    {
        "control_id": "CTRL-07",
        "control_name": "Security Awareness & Phishing Simulation",
        "iso_27001": "A.6.3 Information Security Awareness",
        "soc_2": "CC1.4 Security Training",
        "nist_csf": "PR.AT-1 Awareness & Training",
        "status": "Partial",
        "evidence_link": "output/phishing_analytics.csv",
        "gap": "Finance and HR departments exceed 20% click rate with repeat clickers requiring mandatory retraining.",
    },
    {
        "control_id": "CTRL-08",
        "control_name": "Privileged Access Governance & Review",
        "iso_27001": "A.8.2 Privileged Access Rights",
        "soc_2": "CC6.2 Access Provisioning",
        "nist_csf": "PR.AC-4 Least Privilege",
        "status": "Partial",
        "evidence_link": "data/users.csv (Admin/Service accounts)",
        "gap": "Service accounts exhibit off-hours IAM role assumptions without automated session recording.",
    },
    {
        "control_id": "CTRL-09",
        "control_name": "SOC Audit Trail & Immutable Logging",
        "iso_27001": "A.8.15 Protection of Log Information",
        "soc_2": "CC7.3 Audit Evidence Retention",
        "nist_csf": "PR.PT-1 Audit Record Retention",
        "status": "Implemented",
        "evidence_link": "logs/audit_log.csv & logs/genai_log.csv",
        "gap": "None - all analyst triage actions, SLA escalations, and GenAI outputs logged.",
    },
    {
        "control_id": "CTRL-10",
        "control_name": "Automated Containment & SOAR Integration",
        "iso_27001": "A.5.26 Response to Information Security Incidents",
        "soc_2": "CC7.4 Containment Controls",
        "nist_csf": "RS.MI-1 Incidents Contained",
        "status": "Planned",
        "evidence_link": "docs/soar_roadmap.md (Human-in-the-loop approval active)",
        "gap": "Playbook containment actions require manual console execution; SOAR API webhooks not yet enabled.",
    },
]


def build_compliance_mapping(genai_fn=None) -> pd.DataFrame:
    """Create ISO 27001 / SOC 2 / NIST CSF control matrix with GenAI remediation steps."""
    rows = []
    for ctrl in BASE_CONTROLS:
        row = dict(ctrl)
        if row["status"] == "Implemented":
            row["remediation_steps"] = "Control implemented. Maintain quarterly audit sampling and continuous telemetry checks."
        else:
            if genai_fn is not None:
                row["remediation_steps"] = genai_fn(row["control_id"], row["gap"])
            else:
                row["remediation_steps"] = (
                    f"1. Assign control owner for {row['control_id']} within 7 days. "
                    f"2. Remediate gap: {row['gap']} "
                    f"3. Validate evidence in {row['evidence_link']} and re-audit."
                )
        rows.append(row)

    df = pd.DataFrame(rows)
    df.to_csv(OUTPUT_DIR / "compliance_mapping.csv", index=False)
    return df
