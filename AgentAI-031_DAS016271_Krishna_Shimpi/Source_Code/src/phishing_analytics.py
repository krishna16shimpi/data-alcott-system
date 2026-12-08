"""Phishing Simulation Analytics Module."""

from __future__ import annotations

import pandas as pd

from src.config import DATA_DIR, OUTPUT_DIR


def compute_phishing_analytics(
    phish_df: pd.DataFrame | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Compute per-campaign metrics, per-department risk score, and repeat clickers.

    Department phishing risk score (0-100):
    risk = (0.5 * click_rate + 0.3 * (1 - reported_rate) + 0.2 * repeat_clicker_pct) * 100
    """
    df = phish_df if phish_df is not None else pd.read_csv(DATA_DIR / "phishing_campaigns.csv")

    # 1. Per-campaign metrics
    camp_df = (
        df.groupby(["campaign_id", "campaign_name", "sent_date"], as_index=False)
        .agg(
            send_count=("sent", "sum"),
            opened_count=("opened", "sum"),
            clicked_count=("clicked", "sum"),
            reported_count=("reported", "sum"),
        )
        .sort_values("sent_date")
    )
    camp_df["open_rate"] = (camp_df["opened_count"] / camp_df["send_count"].clip(lower=1)).round(4)
    camp_df["click_rate"] = (camp_df["clicked_count"] / camp_df["send_count"].clip(lower=1)).round(4)
    camp_df["reported_rate"] = (camp_df["reported_count"] / camp_df["send_count"].clip(lower=1)).round(4)

    # 2. Per-user repeat clickers (2+ clicks across 90 days)
    user_stats = (
        df.groupby(["user_id", "user_name", "dept"], as_index=False)
        .agg(total_sent=("sent", "sum"), total_clicks=("clicked", "sum"), total_reported=("reported", "sum"))
    )
    user_stats["repeat_clicker"] = user_stats["total_clicks"] >= 2
    repeat_users_df = user_stats[user_stats["repeat_clicker"]].sort_values("total_clicks", ascending=False).reset_index(drop=True)

    # 3. Per-department risk score
    dept_users = user_stats.groupby("dept", as_index=False).agg(
        total_users=("user_id", "count"),
        repeat_clickers=("repeat_clicker", "sum"),
    )
    dept_events = df.groupby("dept", as_index=False).agg(
        send_count=("sent", "sum"),
        clicked_count=("clicked", "sum"),
        reported_count=("reported", "sum"),
    )
    dept_df = dept_events.merge(dept_users, on="dept", how="left")
    dept_df["click_rate"] = (dept_df["clicked_count"] / dept_df["send_count"].clip(lower=1)).round(4)
    dept_df["reported_rate"] = (dept_df["reported_count"] / dept_df["send_count"].clip(lower=1)).round(4)
    dept_df["repeat_clicker_pct"] = (dept_df["repeat_clickers"] / dept_df["total_users"].clip(lower=1)).round(4)
    dept_df["phishing_risk_score"] = (
        (0.5 * dept_df["click_rate"] + 0.3 * (1.0 - dept_df["reported_rate"]) + 0.2 * dept_df["repeat_clicker_pct"]) * 100.0
    ).round(2)
    dept_df = dept_df.sort_values("phishing_risk_score", ascending=False).reset_index(drop=True)

    # Save department + campaign analytics
    dept_df.to_csv(OUTPUT_DIR / "phishing_analytics.csv", index=False)
    camp_df.to_csv(OUTPUT_DIR / "phishing_campaigns_summary.csv", index=False)
    repeat_users_df.to_csv(OUTPUT_DIR / "phishing_repeat_clickers.csv", index=False)

    return camp_df, dept_df, repeat_users_df
