"""Graph-based Event Correlation Engine using NetworkX connected components."""

from __future__ import annotations

import networkx as nx
import pandas as pd

from src.config import OUTPUT_DIR

SEV_NUMERIC = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def correlate_events(
    events_df: pd.DataFrame,
    window_minutes: int = 15,
    candidate_only: bool = True,
    anomaly_threshold: float = 0.65,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Group related events into incident candidates via graph connected components.

    Nodes = candidate events; Edges = shared user OR shared host OR shared src_ip
    within `window_minutes`.

    Returns (incidents_candidates_df, event_to_incident_df).
    """
    if events_df is None or events_df.empty:
        empty_inc = pd.DataFrame(columns=[
            "incident_id", "start_time", "end_time", "event_count", "sources",
            "primary_user", "primary_host", "primary_src_ip", "max_severity",
            "ioc_hits", "avg_risk_score", "max_risk_score", "rank_score",
            "event_ids", "likely_attack_type",
        ])
        empty_map = pd.DataFrame(columns=["event_id", "incident_id"])
        return empty_inc, empty_map

    df = events_df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)

    if candidate_only:
        risk_col = df["risk_score"] if "risk_score" in df.columns else pd.Series(0.0, index=df.index)
        ioc_col = df["ioc_match"] if "ioc_match" in df.columns else pd.Series(False, index=df.index)
        unusual_col = df["unusual_process"] if "unusual_process" in df.columns else pd.Series(0, index=df.index)
        new_dev_col = df["new_device_flag"] if "new_device_flag" in df.columns else pd.Series(0, index=df.index)
        mask = (
            (risk_col >= anomaly_threshold)
            | (ioc_col == True)  # noqa: E712
            | (df["severity"].isin(["Critical"]))
            | ((df["severity"] == "High") & ((unusual_col == 1) | (new_dev_col == 1)))
        )
        cand = df[mask].copy()
    else:
        cand = df.copy()

    if cand.empty:
        return correlate_events(pd.DataFrame(), window_minutes, candidate_only, anomaly_threshold)

    cand = cand.sort_values("timestamp").reset_index(drop=True)
    window_sec = max(1, int(window_minutes)) * 60

    G = nx.Graph()
    event_ids = cand["event_id"].tolist()
    G.add_nodes_from(range(len(cand)))

    ts_epochs = (cand["timestamp"] - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds().to_numpy()

    # Add edges for consecutive events sharing user, host, or src_ip within window_sec
    for entity_col in ("user", "host", "src_ip"):
        if entity_col not in cand.columns:
            continue
        vals = cand[entity_col].astype(str).tolist()
        last_seen: dict[str, list[int]] = {}
        for idx, val in enumerate(vals):
            if not val or val in ("unknown", "unknown-host", "0.0.0.0"):
                continue
            prev_list = last_seen.get(val)
            if prev_list:
                # Link to most recent event(s) within time window
                for prev_idx in reversed(prev_list):
                    if ts_epochs[idx] - ts_epochs[prev_idx] <= window_sec:
                        G.add_edge(prev_idx, idx)
                        break  # transitivity connects the component
                    else:
                        break
                prev_list.append(idx)
            else:
                last_seen[val] = [idx]

    incidents = []
    event_mapping = []
    comp_idx = 0
    for comp in nx.connected_components(G):
        indices = sorted(comp)
        sub = cand.iloc[indices]
        # Require at least 2 correlated events OR a single Critical/IOC hit event
        has_ioc = bool(sub["ioc_match"].any()) if "ioc_match" in sub.columns else False
        max_sev_num = int(sub["severity"].map(SEV_NUMERIC).fillna(1).max())
        if len(sub) < 2 and not (has_ioc and max_sev_num >= 3):
            continue

        comp_idx += 1
        inc_id = f"INC-{comp_idx:04d}"
        max_sev_label = max(sub["severity"].tolist(), key=lambda s: SEV_NUMERIC.get(s, 1))
        avg_risk = float(sub["risk_score"].mean()) if "risk_score" in sub.columns else 0.5
        max_risk = float(sub["risk_score"].max()) if "risk_score" in sub.columns else 0.5
        ioc_hits = int(sub["ioc_match"].sum()) if "ioc_match" in sub.columns else 0
        rank_score = round(len(sub) * 1.5 + max_sev_num * 10 + ioc_hits * 5 + max_risk * 20, 2)

        likely_type = _infer_attack_type(sub)
        eids = sub["event_id"].tolist()
        for eid in eids:
            event_mapping.append({"event_id": eid, "incident_id": inc_id})

        incidents.append({
            "incident_id": inc_id,
            "start_time": sub["timestamp"].min().isoformat(),
            "end_time": sub["timestamp"].max().isoformat(),
            "event_count": len(sub),
            "sources": "|".join(sorted(sub["source"].unique().tolist())),
            "primary_user": sub["user"].mode().iloc[0],
            "primary_host": sub["host"].mode().iloc[0],
            "primary_src_ip": sub["src_ip"].mode().iloc[0],
            "max_severity": max_sev_label,
            "ioc_hits": ioc_hits,
            "avg_risk_score": round(avg_risk, 4),
            "max_risk_score": round(max_risk, 4),
            "rank_score": rank_score,
            "event_ids": "|".join(eids),
            "likely_attack_type": likely_type,
        })

    inc_df = pd.DataFrame(incidents)
    if not inc_df.empty:
        inc_df = inc_df.sort_values("rank_score", ascending=False).reset_index(drop=True)
        # Re-number cleanly after sorting by rank
        old_to_new = {}
        new_ids = []
        for idx, old_id in enumerate(inc_df["incident_id"], start=1):
            nid = f"INC-{idx:04d}"
            old_to_new[old_id] = nid
            new_ids.append(nid)
        inc_df["incident_id"] = new_ids
        for m in event_mapping:
            m["incident_id"] = old_to_new.get(m["incident_id"], m["incident_id"])

    map_df = pd.DataFrame(event_mapping)
    return inc_df, map_df


def _infer_attack_type(sub: pd.DataFrame) -> str:
    """Infer likely attack category strictly from observed event telemetry."""
    procs = " ".join(sub["process"].astype(str).tolist()).lower() if "process" in sub.columns else ""
    actions = " ".join(sub["event_type"].astype(str).tolist()).lower()
    max_bytes = float(sub["bytes"].max()) if "bytes" in sub.columns else 0.0
    n_events = len(sub)

    if "crypt" in procs or "vssadmin" in procs:
        return "ransomware"
    if "winword_macro" in procs or ("email_sent" in actions and "process_execution" in actions):
        return "phishing"
    if max_bytes >= 10_000_000 and ("s3_get" in actions or "rclone" in procs or "network_connection" in actions):
        return "data_exfiltration"
    if "powershell" in procs or "psexec" in procs or "wmic" in procs or (
        sub["host"].nunique() >= 2 and "process_execution" in actions
    ):
        return "lateral_movement"
    if "login_failed" in actions and ("login_success" in actions or "iam_assume_role" in actions):
        return "account_takeover"
    if n_events >= 5 and "drop" in actions:
        return "ddos"
    return "suspicious_activity"


def correlate_and_save(events_df: pd.DataFrame, window_minutes: int = 15, anomaly_threshold: float = 0.65) -> tuple[pd.DataFrame, pd.DataFrame]:
    inc_df, map_df = correlate_events(events_df, window_minutes=window_minutes, anomaly_threshold=anomaly_threshold)
    out_path = OUTPUT_DIR / "incidents_candidates.csv"
    inc_df.to_csv(out_path, index=False)
    print(f"Correlated {len(inc_df)} incident candidates -> {out_path}")
    return inc_df, map_df
