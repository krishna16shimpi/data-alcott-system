"""Vulnerability Management Module with CVSS + Asset Criticality + Exploit Priority Scoring."""

from __future__ import annotations

from datetime import datetime, timezone
import pandas as pd

from src.config import DATA_DIR, OUTPUT_DIR

CRIT_NORM = {"Low": 0.25, "Medium": 0.50, "High": 0.75, "Critical": 1.0}


def _priority_band(score: float) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def compute_vulnerability_priorities(
    vuln_df: pd.DataFrame | None = None,
    assets_df: pd.DataFrame | None = None,
    ref_date: datetime | None = None,
) -> tuple[pd.DataFrame, dict]:
    """Compute CVE x asset priority scores and top-5 CVEs per asset.

    Formula (scaled 0-100):
    priority = 0.4*(CVSS/10) + 0.3*asset_crit_norm + 0.2*exploit_avail + 0.1*min(days_since_pub/365, 1)
    """
    vuln_df = vuln_df if vuln_df is not None else pd.read_csv(DATA_DIR / "vulnerabilities.csv")
    assets_df = assets_df if assets_df is not None else pd.read_csv(DATA_DIR / "assets.csv")
    ref_dt = ref_date or datetime(2026, 12, 8, tzinfo=timezone.utc)

    asset_map = assets_df.set_index("asset_id").to_dict(orient="index")
    rows = []

    for _, v in vuln_df.iterrows():
        pub_dt = pd.to_datetime(v["published_date"], utc=True, errors="coerce")
        days_pub = int(max(0, (ref_dt - pub_dt).days)) if pd.notna(pub_dt) else 30
        days_norm = min(1.0, days_pub / 365.0)
        cvss_norm = float(v["cvss_score"]) / 10.0
        exp_flag = 1.0 if bool(v["exploit_available"]) else 0.0
        patched = bool(v["patched"])

        aff_list = [a.strip() for a in str(v["affected_assets"]).split("|") if a.strip()]
        for aid in aff_list:
            ainfo = asset_map.get(aid, {"hostname": aid, "criticality": "Medium", "department": "Unknown", "type": "unknown"})
            crit_str = ainfo.get("criticality", "Medium")
            crit_norm = CRIT_NORM.get(crit_str, 0.5)

            raw_prio = 0.4 * cvss_norm + 0.3 * crit_norm + 0.2 * exp_flag + 0.1 * days_norm
            prio_score = round(raw_prio * 100.0, 2)
            rows.append({
                "cve_id": v["cve_id"],
                "description": v["description"],
                "asset_id": aid,
                "hostname": ainfo.get("hostname", aid),
                "department": ainfo.get("department", "Unknown"),
                "asset_criticality": crit_str,
                "cvss_score": float(v["cvss_score"]),
                "exploit_available": bool(v["exploit_available"]),
                "patch_available": bool(v["patch_available"]),
                "patched": patched,
                "days_since_publish": days_pub,
                "priority_score": prio_score,
                "priority_band": _priority_band(prio_score),
            })

    out_df = pd.DataFrame(rows).sort_values("priority_score", ascending=False).reset_index(drop=True)
    # Mark top-5 rank per asset among unpatched CVEs
    open_df = out_df[~out_df["patched"]].copy()
    open_df["asset_rank"] = open_df.groupby("asset_id")["priority_score"].rank(ascending=False, method="first").astype(int)
    top5_map = open_df.set_index(["cve_id", "asset_id"])["asset_rank"].to_dict()
    out_df["top5_for_asset"] = [
        top5_map.get((r["cve_id"], r["asset_id"]), 999) <= 5 and not r["patched"]
        for _, r in out_df.iterrows()
    ]

    out_path = OUTPUT_DIR / "vuln_priorities.csv"
    out_df.to_csv(out_path, index=False)

    total_cves = len(vuln_df)
    open_cves = int((~vuln_df["patched"]).sum())
    pct_patched = round(100.0 * float(vuln_df["patched"].mean()), 2) if total_cves else 0.0
    pub_dates = pd.to_datetime(vuln_df["published_date"], utc=True, errors="coerce")
    mean_days = round(float((ref_dt - pub_dates).dt.days.mean()), 1) if not pub_dates.isna().all() else 0.0

    summary = {
        "total_cves": total_cves,
        "open_cves": open_cves,
        "percent_patched": pct_patched,
        "mean_days_since_publish": mean_days,
        "critical_asset_exposures": int(((~out_df["patched"]) & (out_df["priority_band"] == "Critical")).sum()),
    }
    return out_df, summary
