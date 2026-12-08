"""Generate clean Flowchart and System Architecture diagrams for Report Section 9."""

from __future__ import annotations

import sys
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from src.config import CHARTS_DIR


def _box(ax, x, y, w, h, text, facecolor="#e0f2fe", edgecolor="#0284c7", fontsize=9, bold=True):
    patch = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.02",
        facecolor=facecolor, edgecolor=edgecolor, linewidth=1.6,
    )
    ax.add_patch(patch)
    ax.text(
        x + w / 2, y + h / 2, text,
        ha="center", va="center", fontsize=fontsize,
        fontweight="bold" if bold else "normal", color="#0f172a",
    )


def _arrow(ax, x1, y1, x2, y2):
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>", color="#334155", lw=1.6),
    )


def generate_flowchart() -> str:
    fig, ax = plt.subplots(figsize=(10, 7.5))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

    ax.text(0.5, 0.96, "AgentAI-031 Operational Processing Flowchart", ha="center", va="center", fontsize=13, fontweight="bold")

    _box(ax, 0.30, 0.86, 0.40, 0.065, "1. Multi-Source Telemetry Ingestion\n(Firewall, Endpoint, Identity, Cloud, Email)", "#dbeafe", "#2563eb")
    _arrow(ax, 0.50, 0.86, 0.50, 0.81)

    _box(ax, 0.30, 0.74, 0.40, 0.065, "2. ECS Event Normalizer\n(UTC Timestamps + Unified Taxonomy)", "#e0e7ff", "#4f46e5")
    _arrow(ax, 0.50, 0.74, 0.50, 0.69)

    _box(ax, 0.12, 0.59, 0.34, 0.09, "3a. Hybrid Anomaly Detector\nIsolationForest + XGBoost\n-> Risk Score (0-1)", "#dcfce7", "#16a34a")
    _box(ax, 0.54, 0.59, 0.34, 0.09, "3b. Threat Intel IOC Matcher\nExact IP/Hash, Domain Suffix,\nCIDR Enrichment", "#fef9c3", "#ca8a04")
    _arrow(ax, 0.40, 0.74, 0.29, 0.68)
    _arrow(ax, 0.60, 0.74, 0.71, 0.68)

    _arrow(ax, 0.29, 0.59, 0.42, 0.53)
    _arrow(ax, 0.71, 0.59, 0.58, 0.53)

    _box(ax, 0.26, 0.45, 0.48, 0.075, "4. Graph-Based Correlation Engine\n(NetworkX Connected Components: User / Host / Src IP within 15m)", "#fce7f3", "#db2777")
    _arrow(ax, 0.50, 0.45, 0.50, 0.40)

    _box(ax, 0.26, 0.32, 0.48, 0.075, "5. Contextual Severity Scorer + SHAP\n(0-100 Score, Band, Top-5 SHAP Drivers, SLA Timer)", "#ffedd5", "#ea580c")
    _arrow(ax, 0.50, 0.32, 0.50, 0.27)

    _box(ax, 0.24, 0.19, 0.52, 0.075, "6. GenAI Response Engine (LangChain ChatOpenAI)\n5-Line Summary | 7-Section Playbook | CISO Briefing", "#f3e8ff", "#9333ea")
    _arrow(ax, 0.50, 0.19, 0.50, 0.14)

    _box(ax, 0.20, 0.05, 0.60, 0.08, "7. Role-Based Streamlit SOC UI + Audit Trail\nAnalyst Triage | Human-Confirmed Containment | logs/audit_log.csv", "#f1f5f9", "#475569")

    out = CHARTS_DIR / "flowchart_diagram.png"
    fig.tight_layout(); fig.savefig(out, dpi=220); plt.close(fig)
    return str(out)


def generate_architecture_diagram() -> str:
    fig, ax = plt.subplots(figsize=(11, 7))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

    ax.text(0.5, 0.96, "SentinelAI SOC System Architecture (AgentAI-031)", ha="center", va="center", fontsize=13, fontweight="bold")

    # Layer 1: Data Sources
    _box(ax, 0.04, 0.82, 0.17, 0.09, "Firewall\nLogs", "#dbeafe", "#1d4ed8")
    _box(ax, 0.23, 0.82, 0.17, 0.09, "Endpoint\nTelemetry", "#dbeafe", "#1d4ed8")
    _box(ax, 0.42, 0.82, 0.17, 0.09, "Identity\nIdP / MFA", "#dbeafe", "#1d4ed8")
    _box(ax, 0.61, 0.82, 0.17, 0.09, "Cloud\nAPI / IAM", "#dbeafe", "#1d4ed8")
    _box(ax, 0.80, 0.82, 0.16, 0.09, "Email\nGateway", "#dbeafe", "#1d4ed8")

    for x_mid in [0.125, 0.315, 0.505, 0.695, 0.88]:
        _arrow(ax, x_mid, 0.82, 0.50, 0.75)

    # Layer 2: Normalization & Enrichment
    _box(ax, 0.12, 0.65, 0.76, 0.095, "Ingestion & Enrichment Layer\nECS Multi-Source Normalizer -> Parquet Store  |  Threat Intel IOC Matcher (IP / Domain Suffix / Hash / CIDR)", "#e0e7ff", "#4338ca")
    _arrow(ax, 0.30, 0.65, 0.22, 0.57)
    _arrow(ax, 0.50, 0.65, 0.50, 0.57)
    _arrow(ax, 0.70, 0.65, 0.78, 0.57)

    # Layer 3: Analytics & ML Engines
    _box(ax, 0.05, 0.44, 0.28, 0.125, "Hybrid Detection Engine\nIsolationForest + XGBoost\nPR-Tuned Threshold\nFeature Engineering (9 vars)", "#dcfce7", "#15803d")
    _box(ax, 0.36, 0.44, 0.28, 0.125, "Correlation & Severity\nNetworkX Graph (15m)\nSeverity Scorer (0-100)\nSHAP TreeExplainer", "#fce7f3", "#be185d")
    _box(ax, 0.67, 0.44, 0.28, 0.125, "Risk & Compliance Suite\nCVSS Vulnerability Ranker\nPhishing Dept Risk Scorer\nISO 27001 / SOC 2 / NIST", "#fef9c3", "#a16207")

    _arrow(ax, 0.19, 0.44, 0.35, 0.36)
    _arrow(ax, 0.50, 0.44, 0.50, 0.36)
    _arrow(ax, 0.81, 0.44, 0.65, 0.36)

    # Layer 4: GenAI & SLA Governance
    _box(ax, 0.10, 0.24, 0.80, 0.115, "GenAI & Governance Layer\nLangChain ChatOpenAI (with Offline Fallback): 5-Line Summaries, 7-Section Playbooks, CISO PDF Briefing\nSLA Timer & Auto-Escalation (15m / 1h / 4h / 24h)  |  Immutable audit_log.csv & genai_log.csv", "#f3e8ff", "#7e22ce")
    _arrow(ax, 0.50, 0.24, 0.50, 0.17)

    # Layer 5: Presentation & RBAC
    _box(ax, 0.06, 0.04, 0.88, 0.12, "Streamlit 10-Tab SOC Presentation & RBAC Layer\nDashboard | Event Stream | Alerts | Incidents Kanban | Threat Intel | Vulnerabilities | Phishing | Compliance | Reports | Admin (What-If + Live 100-Event Stream)\nRoles: SOC Analyst | Incident Responder | CISO | Admin", "#f1f5f9", "#334155")

    out = CHARTS_DIR / "architecture_diagram.png"
    fig.tight_layout(); fig.savefig(out, dpi=220); plt.close(fig)
    return str(out)


if __name__ == "__main__":
    print(generate_flowchart())
    print(generate_architecture_diagram())
