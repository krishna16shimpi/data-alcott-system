"""GenAI Security Assistant powered by LangChain ChatOpenAI with Offline Fallback.

All generated outputs are logged to logs/genai_log.csv.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from src.config import (
    INCIDENT_SUMMARIES_DIR,
    LOGS_DIR,
    OPENAI_API_KEY,
    OPENAI_MODEL,
    OUTPUT_DIR,
    PLAYBOOKS_DIR,
)

GENAI_LOG_PATH = LOGS_DIR / "genai_log.csv"

PLAYBOOK_TOOL_COMMANDS = {
    "ransomware": {
        "containment": "Isolate host via CrowdStrike Falcon (`falconctl isolate --host <HOST>`) and disable SMBv2/3 lateral shares.",
        "query": "index=endpoint process IN ('vssadmin_del.exe','lockbit_crypt.exe') OR file_write_count > 100 | stats count by host, user",
        "remediation": "Restore encrypted volumes from immutable offline snapshots; rotate KRBTGT and local admin credentials.",
    },
    "phishing": {
        "containment": "Purge matching message ID across Microsoft Defender / Exchange (`Search-Mailbox -DeleteContent`) and revoke OAuth sessions.",
        "query": "index=email action='LINK_CLICKED' domain='<DOMAIN>' | join user [search index=endpoint action='PROCESS_START']",
        "remediation": "Force MFA re-registration for affected user; block IOC domain at Secure Web Gateway; enroll user in phishing training.",
    },
    "lateral_movement": {
        "containment": "Quarantine pivot workstation in NAC/Firewall (`pan-os block src_ip <SRC_IP>`) and revoke Kerberos TGT tickets.",
        "query": "index=firewall dst_port IN (445,3389,5985) src_ip='<SRC_IP>' | stats dc(dst_ip) by user, process",
        "remediation": "Patch exploited remote management service, enforce tier-0 admin workstation isolation, audit local admin groups.",
    },
    "ddos": {
        "containment": "Enable Cloudflare / WAF rate-limiting and BGP blackhole/scrubbing for offending external CIDR blocks.",
        "query": "index=firewall action='DROP' dst_ip='<HOST_IP>' | timechart span=1m sum(bytes) by src_ip",
        "remediation": "Scale edge ingress autoscaling rules, apply geo-fencing if legitimate traffic is regional, tune SYN flood thresholds.",
    },
    "data_exfiltration": {
        "containment": "Block destination IOC IP/domain on egress firewall (`fw-cli block dst <DST_IP>`) and suspend IAM/cloud API keys.",
        "query": "index=cloud OR index=firewall bytes > 10000000 | stats sum(bytes) as total_bytes by user, dst_ip, domain",
        "remediation": "Enable DLP egress policies on S3/cloud buckets, rotate exposed secrets, conduct legal/privacy breach assessment.",
    },
    "account_takeover": {
        "containment": "Revoke active IdP refresh tokens (`okta-cli user revoke-sessions <USER>`), reset password, and require hardware MFA.",
        "query": "index=identity action IN ('LOGIN_FAILED','LOGIN_SUCCESS') user='<USER>' | stats count by src_ip, geo",
        "remediation": "Enable impossible-travel conditional access policy, audit recent IAM role assumptions and inbox forwarding rules.",
    },
}


class GenAISecurityEngine:
    """Handles LLM prompts via ChatOpenAI with seamless deterministic offline fallback."""

    def __init__(self, api_key: str | None = None, model_name: str | None = None):
        self.api_key = (api_key if api_key is not None else OPENAI_API_KEY).strip()
        self.model_name = model_name or OPENAI_MODEL
        self._llm_cache = {}

    def is_live_llm_available(self) -> bool:
        return bool(self.api_key)

    def _log_genai(self, task_type: str, target_id: str, mode: str, latency_ms: float, output_text: str) -> None:
        row = pd.DataFrame([{
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "task_type": task_type,
            "target_id": target_id,
            "mode": mode,
            "model": self.model_name if mode == "openai" else "deterministic-fallback",
            "latency_ms": round(latency_ms, 1),
            "output_preview": str(output_text).replace("\n", " ")[:240],
        }])
        header = not GENAI_LOG_PATH.exists()
        row.to_csv(GENAI_LOG_PATH, mode="a", header=header, index=False)

    def _invoke_llm(self, prompt: str, temperature: float, fallback_fn) -> tuple[str, str, float]:
        t0 = time.perf_counter()
        if self.is_live_llm_available():
            try:
                from langchain_openai import ChatOpenAI

                if temperature not in self._llm_cache:
                    self._llm_cache[temperature] = ChatOpenAI(
                        api_key=self.api_key,
                        model=self.model_name,
                        temperature=temperature,
                        max_retries=2,
                        timeout=25,
                    )
                resp = self._llm_cache[temperature].invoke(prompt)
                text = getattr(resp, "content", str(resp)).strip()
                if text:
                    return text, "openai", (time.perf_counter() - t0) * 1000.0
            except Exception:
                pass  # Graceful fallback on rate limit, auth error, or network outage

        text = fallback_fn()
        return text, "offline_fallback", (time.perf_counter() - t0) * 1000.0

    def generate_incident_summary(self, incident: dict, save: bool = True) -> str:
        """Generate a strict 5-line incident summary grounded in computed telemetry and SHAP drivers."""
        inc_id = str(incident.get("incident_id", "INC-0000"))
        atype = str(incident.get("likely_attack_type", "suspicious_activity"))
        user = str(incident.get("primary_user", "unknown"))
        host = str(incident.get("primary_host", "unknown"))
        sev_band = str(incident.get("severity_band", "Medium"))
        sev_score = incident.get("severity_score", 50)
        ev_cnt = incident.get("event_count", 1)
        ioc_hits = incident.get("ioc_hits", 0)
        drivers = str(incident.get("shap_top_drivers", "anomaly_score"))
        sla = incident.get("sla_target_min", 60)

        prompt = (
            "Write a 5-line incident summary for a SOC analyst (max 5 numbered lines):\n"
            "(1) What happened;\n"
            "(2) Affected user + asset + risk level;\n"
            "(3) Top-3 anomaly drivers (from SHAP);\n"
            "(4) Likely attack type (account_takeover / lateral_movement / data_exfiltration / phishing / ransomware / ddos / benign);\n"
            "(5) Recommended next action.\n"
            f"Incident data: id={inc_id}, attack_type={atype}, events={ev_cnt}, user={user}, host={host}, "
            f"severity={sev_band} ({sev_score}/100), ioc_hits={ioc_hits}, sla_min={sla}, shap_drivers={drivers}."
        )

        top3 = "; ".join([d.strip() for d in drivers.split(";")[:3]])
        action_hint = PLAYBOOK_TOOL_COMMANDS.get(atype, PLAYBOOK_TOOL_COMMANDS["account_takeover"])["containment"]

        def _fallback() -> str:
            return "\n".join([
                f"1. What happened: Correlated {ev_cnt} security events across {incident.get('sources', 'multiple sources')} with {ioc_hits} Threat Intel IOC match(es).",
                f"2. Affected & Risk: User {user} on host {host} — Severity {sev_band} ({sev_score}/100), SLA {sla} min.",
                f"3. Top-3 SHAP Drivers: {top3}.",
                f"4. Likely Attack Type: {atype.replace('_', ' ').title()} (grounded in observed telemetry).",
                f"5. Next Action: {action_hint} (Analyst confirmation required before execution.)",
            ])

        text, mode, ms = self._invoke_llm(prompt, temperature=0.2, fallback_fn=_fallback)
        self._log_genai("incident_summary", inc_id, mode, ms, text)

        if save:
            out_path = INCIDENT_SUMMARIES_DIR / f"{inc_id}.md"
            out_path.write_text(f"# Incident Summary: {inc_id}\n\n{text}\n", encoding="utf-8")
        return text

    def generate_playbook(self, incident_type: str, save: bool = True) -> str:
        """Generate a 7-section incident response playbook with specific tool commands."""
        key = incident_type.lower().strip().replace(" ", "_")
        cmds = PLAYBOOK_TOOL_COMMANDS.get(key, PLAYBOOK_TOOL_COMMANDS["lateral_movement"])

        prompt = (
            "Generate an incident response playbook. Structure:\n"
            "(1) Detection; (2) Triage steps; (3) Containment actions; (4) Investigation queries; "
            "(5) Remediation; (6) Post-incident; (7) Communication (who + what).\n"
            "Include specific tool commands where applicable. "
            f"Incident type: {key}."
        )

        def _fallback() -> str:
            title = key.replace("_", " ").title()
            return f"""# Incident Response Playbook: {title}

## 1. Detection
- Triggered by Hybrid ML detector (IsolationForest + XGBoost >= calibrated threshold), Graph Correlation Engine (15-min entity window), or Threat Intelligence IOC match.
- Verify SHAP feature drivers and confirm whether `ioc_match` or `unusual_process` contributed to severity escalation.

## 2. Triage Steps
1. Validate affected `user`, `host`, `asset_id` criticality, and user `privilege_level` in the Incident Detail view.
2. Check if the event occurred off-hours or involved a new device / high geo-velocity jump.
3. Cross-reference recent phishing click history and open critical CVEs on the impacted asset.

## 3. Containment Actions *(Analyst Confirmation Required)*
- {cmds['containment']}
- Preserve volatile memory/process snapshots before terminating active malicious sessions.

## 4. Investigation Queries
```splunk
{cmds['query']}
```
- Audit correlated timeline +/- 60 minutes around `start_time` in `output/enriched_events.parquet`.

## 5. Remediation
- {cmds['remediation']}
- Verify asset patch compliance in `output/vuln_priorities.csv` before returning host to production.

## 6. Post-Incident
- Update incident status to `Closed`, record final MTTR vs SLA target, and tag true/false positive outcome for XGBoost retraining.
- Conduct blameless root-cause review and add newly discovered IOCs to `data/threat_intel.csv`.

## 7. Communication (Who + What)
- **SOC Lead & IR Team**: Immediate escalation on Critical/High SLA timer (<15 min / <60 min) with incident ID and containment status.
- **IT Ops & Asset Owner**: Maintenance window coordination for host re-imaging or credential rotation.
- **CISO / Legal**: Summary briefing if privileged accounts or sensitive data exfiltration is confirmed.
"""

        text, mode, ms = self._invoke_llm(prompt, temperature=0.3, fallback_fn=_fallback)
        self._log_genai("playbook", key, mode, ms, text)

        if save:
            out_path = PLAYBOOKS_DIR / f"{key}.md"
            out_path.write_text(text, encoding="utf-8")
        return text

    def explain_anomaly_plain_english(self, event_row: dict) -> str:
        """Explain an anomaly alert in plain English for non-technical stakeholders."""
        eid = str(event_row.get("event_id", "EVT-UNKNOWN"))
        prompt = (
            "Explain this cybersecurity anomaly alert in 3 plain-English sentences for a non-technical executive. "
            "Do not use jargon without explaining it. Cite only the provided numbers:\n"
            f"{event_row}"
        )

        def _fallback() -> str:
            risk_pct = round(float(event_row.get("risk_score", 0.5)) * 100, 1)
            user = event_row.get("user", "a user")
            host = event_row.get("host", "a corporate system")
            ioc_note = " It also communicated with a known malicious external indicator." if event_row.get("ioc_match") else ""
            return (
                f"Our automated monitoring flagged unusual activity involving user {user} on system {host} "
                f"(risk score: {risk_pct}/100). Specifically, the system observed {event_row.get('event_rate_1h', 1)} "
                f"actions within an hour and {event_row.get('failed_logins_1h', 0)} failed login attempts.{ioc_note} "
                f"A security analyst is reviewing this activity to confirm whether it was authorized or needs containment."
            )

        text, mode, ms = self._invoke_llm(prompt, temperature=0.2, fallback_fn=_fallback)
        self._log_genai("plain_english_anomaly", eid, mode, ms, text)
        return text

    def summarize_vulnerabilities(self, vuln_summary: dict, top_cves_df: pd.DataFrame) -> str:
        """Summarize vulnerability posture and prioritize which CVEs to patch first."""
        top_records = top_cves_df.head(5)[["cve_id", "hostname", "cvss_score", "exploit_available", "priority_score"]].to_dict(orient="records")
        prompt = (
            "Summarize this vulnerability posture and explain which top CVEs to fix first and why, citing exact numbers:\n"
            f"Summary: {vuln_summary}\nTop 5 priorities: {top_records}"
        )

        def _fallback() -> str:
            lines = [
                f"**Vulnerability Posture**: {vuln_summary.get('open_cves', 0)} of {vuln_summary.get('total_cves', 0)} CVEs remain open "
                f"({vuln_summary.get('percent_patched', 0)}% patched), with mean age {vuln_summary.get('mean_days_since_publish', 0)} days "
                f"and {vuln_summary.get('critical_asset_exposures', 0)} critical-priority asset exposures.",
                "**Immediate Patch Priorities**:",
            ]
            for r in top_records:
                exp = "Exploit Available" if r["exploit_available"] else "No Public Exploit"
                lines.append(
                    f"- **{r['cve_id']}** on `{r['hostname']}` — Priority {r['priority_score']}/100 "
                    f"(CVSS {r['cvss_score']}, {exp})."
                )
            lines.append("Focus remediation on internet-facing and Critical database/server assets with active exploits first.")
            return "\n".join(lines)

        text, mode, ms = self._invoke_llm(prompt, temperature=0.2, fallback_fn=_fallback)
        self._log_genai("vuln_summary", "vuln_posture", mode, ms, text)
        return text

    def recommend_compliance_remediation(self, control_id: str, gap: str) -> str:
        """Recommend 3 specific remediation steps for a compliance control gap."""
        prompt = f"For control {control_id}, here is the gap: {gap}. Recommend 3 specific remediation steps."

        def _fallback() -> str:
            return (
                f"1) Enforce technical policy remediation for {control_id} targeting: {gap} "
                f"2) Automate weekly compliance evidence verification in the SOC telemetry pipeline. "
                f"3) Track closure milestone in governance review within 14 days."
            )

        text, mode, ms = self._invoke_llm(prompt, temperature=0.2, fallback_fn=_fallback)
        self._log_genai("compliance_remediation", control_id, mode, ms, text)
        return text

    def explain_what_if(self, baseline: dict, simulated: dict, threshold: float, ioc_w: float, window_min: int) -> str:
        """Explain What-If simulator threshold/weight trade-offs."""
        prompt = (
            "Explain the SOC trade-offs of changing detection parameters based strictly on these numbers:\n"
            f"Params: threshold={threshold}, ioc_weight={ioc_w}, window_min={window_min}\n"
            f"Baseline: {baseline}\nSimulated: {simulated}"
        )

        def _fallback() -> str:
            alert_delta = simulated["alerts_generated"] - baseline["alerts_generated"]
            fp_delta = simulated["false_positives"] - baseline["false_positives"]
            tp_delta = round((simulated["tpr"] - baseline["tpr"]) * 100, 1)
            direction = "Lowering" if alert_delta > 0 else "Raising"
            rec = (
                "Keep threshold near calibrated 0.65 or pair with triage automation before lowering further."
                if fp_delta > 20
                else "Proposed setting maintains manageable analyst workload with strong precision."
            )
            return (
                f"{direction} the threshold (to {threshold:.2f}, IOC weight {ioc_w:.2f}, window {window_min}m) "
                f"changes alert volume by {alert_delta:+d} ({simulated['alerts_generated']} total), "
                f"shifts True Positive Rate by {tp_delta:+.1f} percentage points (to {simulated['tpr']*100:.1f}%), "
                f"and shifts False Positives by {fp_delta:+d} (FPR {simulated['fpr']*100:.2f}%). "
                f"Estimated analyst workload: {simulated['analyst_hours']:.1f} hrs. Recommendation: {rec}"
            )

        text, mode, ms = self._invoke_llm(prompt, temperature=0.2, fallback_fn=_fallback)
        self._log_genai("what_if_explanation", f"t={threshold}", mode, ms, text)
        return text

    def generate_ciso_briefing(self, stats: dict) -> str:
        """Generate a ~350-word weekly CISO security briefing grounded strictly in computed stats."""
        prompt = (
            "Generate a weekly security briefing for the CISO (~350 words) with:\n"
            "(1) Threat landscape summary; (2) Incident volume + severity; (3) Top 5 risks with likelihood + impact;\n"
            "(4) Vulnerability posture; (5) Phishing results; (6) 3 recommended actions.\n"
            "Cite specific numbers. Do NOT invent data.\n"
            f"Computed weekly & posture stats: {stats}"
        )

        def _fallback() -> str:
            sev_counts = stats.get("severity_counts", {})
            top_risks = stats.get("top_risks", [])
            risk_lines = "\n".join([f"- {r}" for r in top_risks[:5]]) or "- Elevated multi-stage activity monitored."
            return f"""## Weekly CISO Security Briefing

### 1. Threat Landscape Summary
Over the reporting period, the platform ingested **{stats.get('total_events_week', 0):,}** security events across Firewall, Endpoint, Identity, Cloud, and Email telemetry, enriching **{stats.get('ioc_hits_week', 0)}** events against Threat Intelligence IOCs. Hybrid ML detection (IsolationForest + XGBoost) reduced false positives by **{stats.get('fp_reduction_pct', 60)}%** while maintaining **{stats.get('precision', 0.85)*100:.1f}%** precision.

### 2. Incident Volume & Severity
Graph correlation consolidated raw alerts into **{stats.get('incidents_week', 0)}** distinct incidents (Total 90-day incidents: **{stats.get('incidents_total', 0)}**): Critical **{sev_counts.get('Critical', 0)}**, High **{sev_counts.get('High', 0)}**, Medium **{sev_counts.get('Medium', 0)}**, Low **{sev_counts.get('Low', 0)}**. Mean Time to Detect (MTTD) improved by **{stats.get('mttd_reduction_pct', 50)}%** and Mean Time to Respond (MTTR) averaged **{stats.get('avg_mttr_min', 0):.1f} minutes** with **{stats.get('sla_compliance_pct', 95.0)}%** SLA compliance.

### 3. Top 5 Organizational Risks (Likelihood & Impact)
{risk_lines}

### 4. Vulnerability Posture
Out of **{stats.get('total_cves', 300)}** tracked CVEs, **{stats.get('open_cves', 0)}** remain open (**{stats.get('percent_patched', 0):.1f}%** patched; mean age **{stats.get('mean_days_since_publish', 0)} days**), including **{stats.get('critical_asset_exposures', 0)}** critical-priority exposures on high-value assets.

### 5. Phishing Simulation Results
Across **{stats.get('phish_campaigns', 10)}** simulated campaigns, enterprise click rate averaged **{stats.get('avg_click_rate', 0)*100:.1f}%** and report rate averaged **{stats.get('avg_report_rate', 0)*100:.1f}%**. Highest-risk department: **{stats.get('top_phish_dept', 'Finance')}** (risk score **{stats.get('top_phish_score', 0)}/100**), with **{stats.get('repeat_clickers', 0)}** repeat clickers flagged for targeted training.

### 6. Three Recommended Executive Actions
1. **Patch Critical Exploit-Ready CVEs**: Prioritize the **{stats.get('critical_asset_exposures', 0)}** critical asset exposures with public exploits within a 7-day emergency window.
2. **Enforce Phishing & MFA Controls in {stats.get('top_phish_dept', 'Finance')}**: Mandate targeted security training for the **{stats.get('repeat_clickers', 0)}** repeat clickers and close the 22% non-admin MFA gap.
3. **Approve Tier-1 Containment Automation**: Maintain analyst-in-the-loop approval for Critical incidents while automating Low/Medium IOC egress blocking to sustain >95% SLA compliance.
"""

        text, mode, ms = self._invoke_llm(prompt, temperature=0.3, fallback_fn=_fallback)
        self._log_genai("ciso_briefing", "weekly_briefing", mode, ms, text)
        out_path = OUTPUT_DIR / "ciso_weekly_briefing.md"
        out_path.write_text(text, encoding="utf-8")
        return text

    def export_ciso_briefing_pdf(self, briefing_md: str, out_path: Path | None = None) -> Path:
        """Render the weekly CISO briefing text to a clean PDF via ReportLab."""
        pdf_path = out_path or (OUTPUT_DIR / "ciso_weekly_briefing.pdf")
        doc = SimpleDocTemplate(str(pdf_path), pagesize=letter, title="Weekly CISO Security Briefing")
        styles = getSampleStyleSheet()
        story = []
        for raw_line in briefing_md.splitlines():
            line = raw_line.strip()
            if not line:
                story.append(Spacer(1, 6))
                continue
            # Clean basic markdown syntax for ReportLab Paragraph
            clean = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            while "**" in clean:
                clean = clean.replace("**", "<b>", 1).replace("**", "</b>", 1)
            if clean.startswith("### "):
                story.append(Paragraph(clean[4:], styles["Heading3"]))
            elif clean.startswith("## "):
                story.append(Paragraph(clean[3:], styles["Heading2"]))
            elif clean.startswith("# "):
                story.append(Paragraph(clean[2:], styles["Heading1"]))
            else:
                story.append(Paragraph(clean, styles["BodyText"]))
            story.append(Spacer(1, 4))
        doc.build(story)
        return pdf_path
