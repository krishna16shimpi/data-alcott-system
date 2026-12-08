"""AgentAI-031: AI-Powered Cybersecurity Management Platform (Streamlit SOC UI)."""

from __future__ import annotations

import json
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.config import DATA_DIR, LOGS_DIR, OUTPUT_DIR, PLAYBOOKS_DIR, load_severity_config, save_severity_config
from src.genai_engine import GenAISecurityEngine
from src.pipeline import process_live_event_batch, rescore_on_new_ioc, run_full_pipeline, run_what_if_simulation
from src.sla_audit import compute_sla_summary, log_audit_event
from src.vuln_manager import compute_vulnerability_priorities

st.set_page_config(
    page_title="SentinelAI SOC | AgentAI-031",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

ROLE_TABS = {
    "SOC Analyst": ["Dashboard", "Event Stream", "Alerts", "Incidents", "Threat Intel"],
    "Incident Responder": ["Dashboard", "Event Stream", "Alerts", "Incidents", "Threat Intel", "Vulnerabilities"],
    "CISO": ["Dashboard", "Incidents", "Vulnerabilities", "Phishing", "Compliance", "Reports"],
    "Admin": ["Dashboard", "Event Stream", "Alerts", "Incidents", "Threat Intel", "Vulnerabilities", "Phishing", "Compliance", "Reports", "Admin"],
}

ALL_TABS = ["Dashboard", "Event Stream", "Alerts", "Incidents", "Threat Intel", "Vulnerabilities", "Phishing", "Compliance", "Reports", "Admin"]


@st.cache_data(ttl=30)
def load_platform_data() -> dict:
    """Load precomputed datasets and outputs safely."""
    data = {}
    if (OUTPUT_DIR / "enriched_events.parquet").exists():
        data["events"] = pd.read_parquet(OUTPUT_DIR / "enriched_events.parquet")
    else:
        data["events"] = pd.DataFrame()

    for name, path in [
        ("incidents", OUTPUT_DIR / "incidents_scored.csv"),
        ("alerts", DATA_DIR / "alerts.csv"),
        ("assets", DATA_DIR / "assets.csv"),
        ("users", DATA_DIR / "users.csv"),
        ("intel", DATA_DIR / "threat_intel.csv"),
        ("gt", DATA_DIR / "events_ground_truth.csv"),
        ("vulns", OUTPUT_DIR / "vuln_priorities.csv"),
        ("phish_camp", OUTPUT_DIR / "phishing_campaigns_summary.csv"),
        ("phish_dept", OUTPUT_DIR / "phishing_analytics.csv"),
        ("phish_repeat", OUTPUT_DIR / "phishing_repeat_clickers.csv"),
        ("phish_raw", DATA_DIR / "phishing_campaigns.csv"),
        ("compliance", OUTPUT_DIR / "compliance_mapping.csv"),
    ]:
        data[name] = pd.read_csv(path) if path.exists() else pd.DataFrame()

    eval_path = OUTPUT_DIR / "evaluation_report.json"
    data["eval"] = json.loads(eval_path.read_text(encoding="utf-8")) if eval_path.exists() else {}
    return data


def _ensure_initialized() -> None:
    if not (OUTPUT_DIR / "incidents_scored.csv").exists() or not (OUTPUT_DIR / "enriched_events.parquet").exists():
        st.warning("Initial pipeline artifacts not found. Building datasets, models, and outputs now...")
        with st.spinner("Running initial setup pipeline (takes ~20-40 seconds)..."):
            run_full_pipeline(force_regen=False)
        st.cache_data.clear()
        st.rerun()


def main() -> None:
    _ensure_initialized()
    data = load_platform_data()
    genai = GenAISecurityEngine()

    # --- Sidebar: RBAC Role Switcher + Live Simulator ---
    st.sidebar.title("🛡️ SentinelAI SOC")
    st.sidebar.caption("AgentAI-031 Cybersecurity Platform")

    role = st.sidebar.selectbox("Active Role (RBAC)", ["Admin", "CISO", "Incident Responder", "SOC Analyst"], index=0)
    actor_name = {
        "SOC Analyst": "analyst_1",
        "Incident Responder": "ir_lead_1",
        "CISO": "ciso_exec",
        "Admin": "sec_admin",
    }[role]

    if genai.is_live_llm_available():
        st.sidebar.success("GenAI: Live OpenAI API Connected")
    else:
        st.sidebar.info("GenAI: Offline Deterministic Mode (Add OPENAI_API_KEY in .env for live LLM)")

    st.sidebar.divider()
    st.sidebar.subheader("⚡ Live Event Simulator")
    if st.sidebar.button("Stream Next 100 Events", use_container_width=True, type="primary"):
        with st.spinner("Ingesting, normalizing, scoring & correlating 100 live events..."):
            res = process_live_event_batch(100)
        st.cache_data.clear()
        st.sidebar.success(
            f"Streamed {res['streamed_events']} events | "
            f"{res['anomalies_detected']} anomalies | {res['ioc_hits']} IOC hits | "
            f"{res['new_incidents']} new incident(s)"
        )
        st.rerun()

    st.sidebar.divider()
    allowed_tabs = ROLE_TABS[role]
    st.sidebar.caption(f"Authorized Modules ({len(allowed_tabs)}/10): " + ", ".join(allowed_tabs))

    # Data slices scoped by RBAC
    events_df = data["events"]
    incidents_df = data["incidents"].copy()
    if role == "SOC Analyst" and not incidents_df.empty and "assigned_analyst" in incidents_df.columns:
        incidents_scoped = incidents_df[incidents_df["assigned_analyst"] == "analyst_1"].copy()
        if incidents_scoped.empty:
            incidents_scoped = incidents_df.head(10).copy()
    else:
        incidents_scoped = incidents_df

    # Render tabs permitted for the active role
    tabs = st.tabs(allowed_tabs)
    tab_map = dict(zip(allowed_tabs, tabs))

    # ==================== 1. DASHBOARD ====================
    if "Dashboard" in tab_map:
        with tab_map["Dashboard"]:
            st.header("📊 Executive & SOC Operations Dashboard")
            sla_stats = compute_sla_summary(incidents_scoped)
            recent_anomalies = int(events_df["is_anomaly"].sum()) if not events_df.empty else 0
            eval_base = data["eval"].get("baseline_vs_hybrid", {})

            c1, c2, c3, c4, c5 = st.columns(5)
            c1.metric("Ingested Events (90d)", f"{len(events_df):,}")
            c2.metric("Anomalous Alerts", f"{recent_anomalies:,}", f"-{eval_base.get('fp_reduction_pct', 68)}% FP vs baseline", delta_color="inverse")
            c3.metric("Correlated Incidents", f"{len(incidents_scoped):,}")
            c4.metric("Avg MTTR", f"{sla_stats['avg_mttr_min']:.1f} min", f"-{eval_base.get('mttr_reduction_pct', 55)}% vs baseline", delta_color="inverse")
            c5.metric("SLA Compliance", f"{sla_stats['sla_compliance_pct']:.1f}%", f"{sla_stats['at_risk_count']} at-risk / {sla_stats['breached_count']} breached", delta_color="off")

            col_l, col_r = st.columns(2)
            with col_l:
                if not incidents_scoped.empty:
                    sev_counts = incidents_scoped["severity_band"].value_counts().reindex(["Critical", "High", "Medium", "Low"], fill_value=0).reset_index()
                    sev_counts.columns = ["Severity", "Count"]
                    fig_sev = px.bar(
                        sev_counts, x="Severity", y="Count", color="Severity",
                        color_discrete_map={"Critical": "#dc2626", "High": "#ea580c", "Medium": "#eab308", "Low": "#22c55e"},
                        title="Incidents by Severity Band",
                    )
                    st.plotly_chart(fig_sev, use_container_width=True)
            with col_r:
                if not events_df.empty:
                    anom_df = events_df[events_df["is_anomaly"] == 1]
                    if not anom_df.empty:
                        hm = anom_df.groupby(["source", "severity"]).size().reset_index(name="count")
                        piv = hm.pivot(index="source", columns="severity", values="count").fillna(0)
                        fig_hm = px.imshow(piv, text_auto=True, color_continuous_scale="YlOrRd", title="Anomaly Heatmap: Telemetry Source vs Severity")
                        st.plotly_chart(fig_hm, use_container_width=True)

            col_u, col_a = st.columns(2)
            with col_u:
                st.subheader("Top Risk Users")
                if not incidents_scoped.empty:
                    top_u = (
                        incidents_scoped.groupby("primary_user", as_index=False)
                        .agg(incidents=("incident_id", "count"), max_severity=("severity_score", "max"), ioc_hits=("ioc_hits", "sum"))
                        .sort_values("max_severity", ascending=False)
                        .head(8)
                    )
                    st.dataframe(top_u, use_container_width=True, hide_index=True)
            with col_a:
                st.subheader("Top Risk Assets")
                if not incidents_scoped.empty:
                    top_a = (
                        incidents_scoped.groupby("primary_host", as_index=False)
                        .agg(incidents=("incident_id", "count"), max_severity=("severity_score", "max"), ioc_hits=("ioc_hits", "sum"))
                        .sort_values("max_severity", ascending=False)
                        .head(8)
                    )
                    st.dataframe(top_a, use_container_width=True, hide_index=True)

    # ==================== 2. EVENT STREAM ====================
    if "Event Stream" in tab_map:
        with tab_map["Event Stream"]:
            st.header("📡 Normalized ECS Event Stream")
            f1, f2, f3 = st.columns(3)
            src_filter = f1.multiselect("Source", ["Firewall", "Endpoint", "Identity", "Cloud", "Email"], default=["Firewall", "Endpoint", "Identity", "Cloud", "Email"])
            only_anom = f2.checkbox("Only Anomalies / IOC Hits", value=True)
            max_rows = f3.slider("Display Rows", 50, 500, 150, step=50)

            ev_view = events_df[events_df["source"].isin(src_filter)] if not events_df.empty else events_df
            if only_anom and not ev_view.empty:
                ev_view = ev_view[(ev_view["is_anomaly"] == 1) | (ev_view["ioc_match"] == True)]  # noqa: E712

            ev_recent = ev_view.sort_values("timestamp", ascending=False).head(max_rows) if not ev_view.empty else ev_view
            cols_show = ["event_id", "timestamp", "source", "event_type", "user", "host", "asset_id", "src_ip", "dst_ip", "severity", "risk_score", "ioc_match", "internal_ioc_flag"]
            existing_cols = [c for c in cols_show if c in ev_recent.columns]
            st.dataframe(ev_recent[existing_cols], use_container_width=True, hide_index=True)

            if not ev_recent.empty:
                st.subheader("🗣️ Plain-English Anomaly Explanation (GenAI)")
                sel_eid = st.selectbox("Select Event ID to Explain", ev_recent["event_id"].head(25).tolist())
                if st.button("Explain Selected Event for Stakeholders"):
                    row_dict = ev_recent[ev_recent["event_id"] == sel_eid].iloc[0].to_dict()
                    st.info(genai.explain_anomaly_plain_english(row_dict))

    # ==================== 3. ALERTS ====================
    if "Alerts" in tab_map:
        with tab_map["Alerts"]:
            st.header("🚨 Alert Triage Queue")
            if not events_df.empty:
                alert_feed = events_df[(events_df["is_anomaly"] == 1) | (events_df["ioc_match"] == True)].sort_values("risk_score", ascending=False).head(100)  # noqa: E712
                st.dataframe(
                    alert_feed[["event_id", "timestamp", "source", "user", "host", "severity", "risk_score", "ioc_match", "ioc_type", "event_rate_1h", "failed_logins_1h"]],
                    use_container_width=True, hide_index=True,
                )
                st.subheader("Analyst Triage Actions")
                tc1, tc2, tc3 = st.columns([2, 2, 1])
                t_eid = tc1.selectbox("Alert Event ID", alert_feed["event_id"].tolist())
                t_action = tc2.radio("Action", ["Investigate", "False Positive", "Escalate"], horizontal=True)
                if tc3.button("Submit Triage", use_container_width=True):
                    log_audit_event(actor_name, role, f"ALERT_{t_action.upper().replace(' ', '_')}", t_eid, f"Triage decision by {role}")
                    st.success(f"Logged `{t_action}` on `{t_eid}` to audit_log.csv")

    # ==================== 4. INCIDENTS ====================
    if "Incidents" in tab_map:
        with tab_map["Incidents"]:
            st.header("🔥 Correlated Incidents & Response Workflow")
            if incidents_scoped.empty:
                st.info("No incidents found.")
            else:
                st.subheader("SOC Kanban Board")
                kcols = st.columns(4)
                for idx_s, status_name in enumerate(["Open", "Investigating", "Contained", "Closed"]):
                    with kcols[idx_s]:
                        sub_k = incidents_scoped[incidents_scoped["status"] == status_name]
                        st.markdown(f"**{status_name} ({len(sub_k)})**")
                        for _, kr in sub_k.head(6).iterrows():
                            badge = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}.get(kr["severity_band"], "⚪")
                            breach_txt = " ⚠️SLA BREACH" if kr.get("sla_breached") else ""
                            st.info(
                                f"{badge} **{kr['incident_id']}** ({kr['severity_score']}/100){breach_txt}\n\n"
                                f"{kr['likely_attack_type'].replace('_', ' ').title()} | {kr['event_count']} events | `{kr['primary_host']}`"
                            )

                st.divider()
                st.subheader("🔎 Incident Detail, SHAP Drivers & GenAI Playbook")
                sel_inc_id = st.selectbox("Select Incident", incidents_scoped["incident_id"].tolist())
                inc_row = incidents_scoped[incidents_scoped["incident_id"] == sel_inc_id].iloc[0]

                m1, m2, m3, m4, m5 = st.columns(5)
                m1.metric("Severity Score", f"{inc_row['severity_score']}/100", inc_row["severity_band"])
                m2.metric("Events Correlated", int(inc_row["event_count"]))
                m3.metric("IOC Matches", int(inc_row["ioc_hits"]))
                m4.metric("SLA Target / Elapsed", f"{inc_row['sla_target_min']}m", f"{inc_row['elapsed_min']}m elapsed")
                m5.metric("Status", inc_row["status"], "Auto-Escalated" if inc_row.get("auto_escalated") else "Normal")

                d_left, d_right = st.columns(2)
                with d_left:
                    st.markdown("#### 🤖 GenAI 5-Line Incident Summary")
                    summary_txt = str(inc_row.get("genai_summary", "")).strip()
                    if not summary_txt or summary_txt == "nan":
                        summary_txt = genai.generate_incident_summary(inc_row.to_dict(), save=True)
                    st.success(summary_txt)

                    st.markdown("#### 📊 Top-5 SHAP Severity Drivers")
                    drivers_raw = str(inc_row.get("shap_top_drivers", ""))
                    driver_items = []
                    for part in drivers_raw.split(";"):
                        part = part.strip()
                        if "(SHAP" in part:
                            fname = part.split("=")[0].strip()
                            sval = float(part.split("SHAP")[1].replace(")", "").strip())
                            driver_items.append({"Feature": fname, "SHAP Impact": sval})
                    if driver_items:
                        ddf = pd.DataFrame(driver_items)
                        fig_sh = px.bar(ddf, x="SHAP Impact", y="Feature", orientation="h", color="SHAP Impact", color_continuous_scale="RdBu_r")
                        fig_sh.update_layout(height=280, margin=dict(l=10, r=10, t=20, b=10))
                        st.plotly_chart(fig_sh, use_container_width=True)

                with d_right:
                    st.markdown("#### 📖 GenAI Incident Response Playbook")
                    atype = str(inc_row.get("likely_attack_type", "lateral_movement"))
                    pb_path = PLAYBOOKS_DIR / f"{atype}.md"
                    pb_txt = pb_path.read_text(encoding="utf-8") if pb_path.exists() else genai.generate_playbook(atype, save=True)
                    with st.expander(f"Playbook: {atype.replace('_', ' ').title()}", expanded=True):
                        st.markdown(pb_txt)

                st.markdown("#### ⏱️ Correlated Event Timeline")
                eids = str(inc_row["event_ids"]).split("|")
                if not events_df.empty:
                    tl_df = events_df[events_df["event_id"].isin(eids)].sort_values("timestamp")
                    st.dataframe(tl_df[["event_id", "timestamp", "source", "event_type", "user", "host", "src_ip", "dst_ip", "severity", "risk_score", "ioc_match"]], use_container_width=True, hide_index=True)

                st.markdown("#### 🛡️ Containment & Status Update (Human Confirmation Required)")
                sc1, sc2, sc3 = st.columns([2, 2, 1])
                new_status = sc1.selectbox("Update Status", ["Open", "Investigating", "Contained", "Closed"], index=["Open", "Investigating", "Contained", "Closed"].index(inc_row["status"]))
                confirm_contain = sc2.checkbox("I confirm analyst verification before containment/closure")
                if sc3.button("Apply Status", use_container_width=True):
                    if new_status in ("Contained", "Closed") and not confirm_contain:
                        st.error("Analyst confirmation checkbox is required for containment/closure.")
                    else:
                        full_inc = pd.read_csv(OUTPUT_DIR / "incidents_scored.csv")
                        full_inc.loc[full_inc["incident_id"] == sel_inc_id, "status"] = new_status
                        full_inc.to_csv(OUTPUT_DIR / "incidents_scored.csv", index=False)
                        log_audit_event(actor_name, role, "INCIDENT_STATUS_CHANGE", sel_inc_id, f"Changed to {new_status}")
                        st.cache_data.clear()
                        st.success(f"Updated {sel_inc_id} -> {new_status}")
                        st.rerun()

    # ==================== 5. THREAT INTEL ====================
    if "Threat Intel" in tab_map:
        with tab_map["Threat Intel"]:
            st.header("🕵️ Threat Intelligence & IOC Enrichment")
            intel_df = data["intel"].copy()
            if role == "SOC Analyst" and not intel_df.empty:
                st.caption("RBAC Notice: IOC raw indicators partially masked for Tier-1 SOC Analyst role.")
                intel_df["value"] = intel_df["value"].astype(str).apply(lambda s: s[:4] + "****" + s[-3:] if len(s) > 8 else "****")

            ti1, ti2 = st.columns(2)
            ti1.metric("Total Tracked IOCs", len(intel_df))
            ti2.metric("Total Enriched Event IOC Hits", int(events_df["ioc_match"].sum()) if not events_df.empty else 0)

            st.dataframe(intel_df.head(100), use_container_width=True, hide_index=True)

            if role in ("Incident Responder", "Admin"):
                st.subheader("➕ Add Custom IOC & Rescore Incidents")
                ic1, ic2, ic3, ic4 = st.columns([1, 2, 1, 1])
                new_type = ic1.selectbox("Type", ["IP", "domain", "hash", "cidr"])
                new_val = ic2.text_input("Indicator Value", placeholder="e.g. 10.0.0.1 or evil-domain.com")
                new_conf = ic3.slider("Confidence", 50, 100, 95)
                if ic4.button("Add & Rescore", use_container_width=True) and new_val.strip():
                    with st.spinner("Re-enriching events and rescoring incidents..."):
                        r_res = rescore_on_new_ioc(new_type, new_val, confidence=new_conf)
                    st.cache_data.clear()
                    st.success(f"IOC added. Total IOC hits: {r_res['total_ioc_hits']}, Incidents rescored: {r_res['incidents_rescored']}")
                    st.rerun()

    # ==================== 6. VULNERABILITIES ====================
    if "Vulnerabilities" in tab_map:
        with tab_map["Vulnerabilities"]:
            st.header("🩹 Vulnerability Management (CVSS + Asset Criticality)")
            v_df = data["vulns"]
            _, v_sum = compute_vulnerability_priorities(assets_df=data["assets"])

            vc1, vc2, vc3, vc4 = st.columns(4)
            vc1.metric("Total CVEs", v_sum["total_cves"])
            vc2.metric("Open CVEs", v_sum["open_cves"])
            vc3.metric("% Patched", f"{v_sum['percent_patched']}%")
            vc4.metric("Mean Age (Days)", v_sum["mean_days_since_publish"])

            if st.button("🤖 Generate GenAI Vulnerability Prioritization Brief"):
                st.info(genai.summarize_vulnerabilities(v_sum, v_df[~v_df["patched"]]))

            only_top5 = st.checkbox("Show Top-5 Unpatched CVEs per Asset Only", value=True)
            v_show = v_df[v_df["top5_for_asset"] == True] if (only_top5 and not v_df.empty) else v_df  # noqa: E712
            st.dataframe(v_show.head(150), use_container_width=True, hide_index=True)

    # ==================== 7. PHISHING ====================
    if "Phishing" in tab_map:
        with tab_map["Phishing"]:
            st.header("🎣 Phishing Simulation Analytics")
            p_camp = data["phish_camp"]
            p_dept = data["phish_dept"]
            p_rep = data["phish_repeat"]
            p_raw = data["phish_raw"]

            pc1, pc2 = st.columns(2)
            with pc1:
                if not p_dept.empty:
                    fig_pd = px.bar(p_dept, x="dept", y="phishing_risk_score", color="phishing_risk_score", color_continuous_scale="Reds", title="Department Phishing Risk Score (0-100)")
                    st.plotly_chart(fig_pd, use_container_width=True)
            with pc2:
                if not p_raw.empty:
                    hm_df = p_raw.groupby(["dept", "campaign_name"], as_index=False)["clicked"].mean()
                    piv_p = hm_df.pivot(index="dept", columns="campaign_name", values="clicked") * 100
                    fig_phm = px.imshow(piv_p.round(1), text_auto=True, color_continuous_scale="OrRd", title="Click Rate (%) Heatmap: Department vs Campaign")
                    st.plotly_chart(fig_phm, use_container_width=True)

            st.subheader("Campaign Summary")
            st.dataframe(p_camp, use_container_width=True, hide_index=True)
            st.subheader(f"High-Risk Repeat Clickers (2+ Clicks in 90 Days: {len(p_rep)} Users)")
            st.dataframe(p_rep, use_container_width=True, hide_index=True)

    # ==================== 8. COMPLIANCE ====================
    if "Compliance" in tab_map:
        with tab_map["Compliance"]:
            st.header("📋 Compliance Mapping (ISO 27001 / SOC 2 / NIST CSF)")
            comp_df = data["compliance"]
            if not comp_df.empty:
                st.dataframe(comp_df, use_container_width=True, hide_index=True)

    # ==================== 9. REPORTS ====================
    if "Reports" in tab_map:
        with tab_map["Reports"]:
            st.header("📑 CISO Executive Briefing & Exports")
            brief_path = OUTPUT_DIR / "ciso_weekly_briefing.md"
            pdf_path = OUTPUT_DIR / "ciso_weekly_briefing.pdf"

            if brief_path.exists():
                b_txt = brief_path.read_text(encoding="utf-8")
                st.markdown(b_txt)
            if pdf_path.exists():
                st.download_button(
                    "⬇️ Download Weekly CISO Briefing (PDF)",
                    data=pdf_path.read_bytes(),
                    file_name="ciso_weekly_briefing.pdf",
                    mime="application/pdf",
                )

            st.divider()
            st.subheader("Monthly Security Posture CSV Exports")
            ex1, ex2 = st.columns(2)
            if not incidents_df.empty:
                ex1.download_button("Download Scored Incidents CSV", incidents_df.to_csv(index=False), "incidents_scored.csv", "text/csv")
            if not data["vulns"].empty:
                ex2.download_button("Download Vulnerability Priorities CSV", data["vulns"].to_csv(index=False), "vuln_priorities.csv", "text/csv")

            if data["eval"]:
                st.subheader("Model & Platform Evaluation Summary")
                st.json(data["eval"].get("targets_passed", {}))

    # ==================== 10. ADMIN ====================
    if "Admin" in tab_map:
        with tab_map["Admin"]:
            st.header("⚙️ Admin: What-If Simulator, Configuration & Audit Logs")
            st.subheader("🎛️ Interactive What-If Detection Simulator")
            w1, w2, w3 = st.columns(3)
            sim_thresh = w1.slider("Anomaly Threshold", 0.30, 0.95, 0.65, 0.05)
            sim_ioc_w = w2.slider("IOC Boost Weight", 0.0, 0.60, 0.20, 0.05)
            sim_win = w3.slider("Correlation Window (Minutes)", 5, 60, 15, 5)

            if not events_df.empty and not data["gt"].empty:
                base_m, sim_m = run_what_if_simulation(events_df, data["gt"], sim_thresh, sim_ioc_w, sim_win)
                sc1, sc2, sc3, sc4 = st.columns(4)
                sc1.metric("Alerts Generated", sim_m["alerts_generated"], f"{sim_m['alerts_generated'] - base_m['alerts_generated']:+d} vs baseline", delta_color="inverse")
                sc2.metric("True Positive Rate", f"{sim_m['tpr']*100:.1f}%", f"{(sim_m['tpr'] - base_m['tpr'])*100:+.1f}%")
                sc3.metric("False Positives", sim_m["false_positives"], f"{sim_m['false_positives'] - base_m['false_positives']:+d}", delta_color="inverse")
                sc4.metric("Analyst Workload", f"{sim_m['analyst_hours']:.1f} hrs", f"{sim_m['analyst_hours'] - base_m['analyst_hours']:+.1f} hrs", delta_color="inverse")

                if st.button("🤖 Explain What-If Trade-offs (GenAI)"):
                    st.info(genai.explain_what_if(base_m, sim_m, sim_thresh, sim_ioc_w, sim_win))

            st.divider()
            st.subheader("🔧 Platform Controls & Configuration")
            cfg = load_severity_config()
            if st.button("🔄 Retrain Models & Rebuild Full Pipeline"):
                with st.spinner("Retraining IsolationForest, XGBoost, Severity & SHAP models..."):
                    run_full_pipeline(force_regen=False)
                st.cache_data.clear()
                st.success("Full pipeline retrained and refreshed!")

            st.json(cfg)

            st.divider()
            l1, l2 = st.columns(2)
            with l1:
                st.subheader("Audit Log (`logs/audit_log.csv`)")
                ap = LOGS_DIR / "audit_log.csv"
                if ap.exists():
                    st.dataframe(pd.read_csv(ap).tail(50), use_container_width=True, hide_index=True)
            with l2:
                st.subheader("GenAI Log (`logs/genai_log.csv`)")
                gp = LOGS_DIR / "genai_log.csv"
                if gp.exists():
                    st.dataframe(pd.read_csv(gp).tail(50), use_container_width=True, hide_index=True)


if __name__ == "__main__":
    main()
