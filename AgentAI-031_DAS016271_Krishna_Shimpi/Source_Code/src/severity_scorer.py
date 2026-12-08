"""Incident Severity Scorer (0-100) + XGBoost Expert-Label Model + SHAP Drivers."""

from __future__ import annotations

import json
import joblib
import numpy as np
import pandas as pd
import shap
from sklearn.metrics import accuracy_score, f1_score, r2_score
from sklearn.model_selection import train_test_split
from xgboost import XGBRegressor

from src.config import MODELS_DIR, OUTPUT_DIR, load_severity_config

CRIT_NORM = {"Low": 0.25, "Medium": 0.50, "High": 0.75, "Critical": 1.0}
PRIV_NORM = {"Standard": 0.25, "Power": 0.50, "Service": 0.75, "Admin": 1.0}

SEVERITY_FEATURES = [
    "anomaly_score",
    "asset_criticality",
    "privilege_level",
    "ioc_match_ratio",
    "historical_pattern",
    "event_count",
]


def score_band(score: float, bands: dict | None = None) -> str:
    bands = bands or load_severity_config()["severity_bands"]
    if score >= bands.get("Critical", 85):
        return "Critical"
    if score >= bands.get("High", 70):
        return "High"
    if score >= bands.get("Medium", 50):
        return "Medium"
    return "Low"


class IncidentSeverityScorer:
    """Computes configurable contextual severity scores + SHAP explanations."""

    def __init__(self):
        self.model = XGBRegressor(
            n_estimators=120,
            max_depth=4,
            learning_rate=0.08,
            random_state=42,
        )
        self.explainer = None
        self.is_trained = False
        self.metrics: dict = {}

    def compute_weighted_severity(
        self,
        anomaly_score: float,
        asset_crit_norm: float,
        priv_norm: float,
        ioc_flag: float,
        hist_pattern: float,
        weights: dict | None = None,
    ) -> float:
        w = weights or load_severity_config()["severity_weights"]
        raw = (
            w["anomaly_score"] * anomaly_score * 100.0
            + w["asset_criticality"] * asset_crit_norm * 100.0
            + w["privilege_level"] * priv_norm * 100.0
            + w["ioc_match"] * ioc_flag * 100.0
            + w["historical_pattern"] * hist_pattern * 100.0
        )
        return round(float(np.clip(raw, 0.0, 100.0)), 2)

    def fit_expert_model(
        self,
        alerts_df: pd.DataFrame,
        enriched_events_df: pd.DataFrame,
        assets_df: pd.DataFrame,
        users_df: pd.DataFrame,
    ) -> dict:
        """Train XGBoost regressor against expert-labeled severity and compute SHAP explainer."""
        host_crit = dict(zip(assets_df["hostname"], assets_df["criticality"].map(CRIT_NORM).fillna(0.5)))
        user_priv = dict(zip(users_df["user_id"], users_df["privilege_level"].map(PRIV_NORM).fillna(0.25)))

        ev_lookup = enriched_events_df.set_index("event_id")
        rows = []
        targets = []
        target_bands = []

        # User historical attack counts
        hist_counts = alerts_df[alerts_df["true_positive"] == 1]["user"].value_counts().to_dict()

        for _, a in alerts_df.iterrows():
            eid = a["event_id"]
            if eid not in ev_lookup.index:
                continue
            ev = ev_lookup.loc[eid]
            if isinstance(ev, pd.DataFrame):
                ev = ev.iloc[0]

            anom = float(ev.get("risk_score", 0.5))
            acrit = float(host_crit.get(a["host"], 0.5))
            upriv = float(user_priv.get(a["user"], 0.25))
            ioc_r = 1.0 if bool(ev.get("ioc_match", False)) else 0.0
            h_pat = min(1.0, hist_counts.get(a["user"], 0) / 5.0)
            rows.append([anom, acrit, upriv, ioc_r, h_pat, 1.0])
            targets.append(float(a["expert_severity_score"]))
            target_bands.append(str(a["expert_severity_band"]))

        X = np.array(rows, dtype=float)
        y = np.array(targets, dtype=float)
        y_bands = np.array(target_bands)

        X_tr, X_te, y_tr, y_te, b_tr, b_te = train_test_split(
            X, y, y_bands, test_size=0.30, random_state=42
        )
        self.model.fit(X_tr, y_tr)
        self.explainer = shap.TreeExplainer(self.model)
        self.is_trained = True

        preds = np.clip(self.model.predict(X_te), 0.0, 100.0)
        pred_bands = np.array([score_band(p) for p in preds])

        # Agreement: within-band exact match OR within +/- 10 points of expert score
        band_acc = float(accuracy_score(b_te, pred_bands))
        within_10 = float(np.mean(np.abs(preds - y_te) <= 10.0))

        shap_vals = self.explainer.shap_values(X_te)
        global_imp = {
            col: round(float(np.mean(np.abs(shap_vals[:, idx]))), 4)
            for idx, col in enumerate(SEVERITY_FEATURES)
        }

        self.metrics = {
            "band_agreement": round(band_acc, 4),
            "within_10_agreement": round(within_10, 4),
            "r2_score": round(float(r2_score(y_te, preds)), 4),
            "macro_f1": round(float(f1_score(b_te, pred_bands, average="macro", zero_division=0)), 4),
            "global_shap_importance": global_imp,
        }
        return self.metrics

    def score_incidents(
        self,
        incidents_df: pd.DataFrame,
        enriched_events_df: pd.DataFrame,
        assets_df: pd.DataFrame,
        users_df: pd.DataFrame,
        weights: dict | None = None,
    ) -> pd.DataFrame:
        """Score every correlated incident (0-100) + compute top-5 SHAP drivers."""
        if incidents_df is None or incidents_df.empty:
            return pd.DataFrame()

        host_crit = dict(zip(assets_df["hostname"], assets_df["criticality"].map(CRIT_NORM).fillna(0.5)))
        user_priv = dict(zip(users_df["user_id"], users_df["privilege_level"].map(PRIV_NORM).fillna(0.25)))
        user_hist = enriched_events_df[enriched_events_df.get("is_anomaly", 0) == 1]["user"].value_counts().to_dict()

        cfg = load_severity_config()
        w = weights or cfg["severity_weights"]
        bands = cfg["severity_bands"]

        feat_rows = []
        weighted_scores = []
        for _, inc in incidents_df.iterrows():
            anom = float(inc.get("max_risk_score", 0.5))
            acrit = float(host_crit.get(inc.get("primary_host", ""), 0.5))
            upriv = float(user_priv.get(inc.get("primary_user", ""), 0.25))
            ev_cnt = max(1, int(inc.get("event_count", 1)))
            ioc_flag = 1.0 if int(inc.get("ioc_hits", 0)) > 0 else 0.0
            h_pat = min(1.0, user_hist.get(inc.get("primary_user", ""), 0) / 10.0)

            ws = self.compute_weighted_severity(anom, acrit, upriv, ioc_flag, h_pat, weights=w)
            weighted_scores.append(ws)
            feat_rows.append([anom, acrit, upriv, ioc_flag, h_pat, float(ev_cnt)])

        X_inc = np.array(feat_rows, dtype=float)
        if self.is_trained and self.explainer is not None:
            ml_scores = np.clip(self.model.predict(X_inc), 0.0, 100.0)
            # Blend configurable business weights (60%) with expert-calibrated ML score (40%)
            final_scores = np.round(0.60 * np.array(weighted_scores) + 0.40 * ml_scores, 2)
            shap_matrix = self.explainer.shap_values(X_inc)
        else:
            final_scores = np.array(weighted_scores)
            shap_matrix = X_inc * np.array([w["anomaly_score"], w["asset_criticality"], w["privilege_level"], w["ioc_match"], w["historical_pattern"], 0.05]) * 100.0

        out = incidents_df.copy()
        out["severity_score"] = final_scores
        out["severity_band"] = [score_band(s, bands) for s in final_scores]
        out["asset_criticality_norm"] = [round(r[1], 2) for r in feat_rows]
        out["privilege_norm"] = [round(r[2], 2) for r in feat_rows]
        out["historical_pattern_score"] = [round(r[4], 2) for r in feat_rows]

        top_drivers = []
        for idx in range(len(out)):
            sv = shap_matrix[idx]
            pairs = sorted(
                [(SEVERITY_FEATURES[j], round(float(sv[j]), 2), round(float(X_inc[idx][j]), 3)) for j in range(len(SEVERITY_FEATURES))],
                key=lambda x: abs(x[1]),
                reverse=True,
            )[:5]
            top_drivers.append("; ".join([f"{name}={val} (SHAP {s:+.2f})" for name, s, val in pairs]))
        out["shap_top_drivers"] = top_drivers
        return out

    def save(self) -> None:
        joblib.dump(self.model, MODELS_DIR / "severity_xgb.joblib")
        with open(MODELS_DIR / "severity_meta.json", "w", encoding="utf-8") as f:
            json.dump({"is_trained": self.is_trained, "metrics": self.metrics}, f, indent=2)

    @classmethod
    def load(cls) -> "IncidentSeverityScorer":
        scorer = cls()
        scorer.model = joblib.load(MODELS_DIR / "severity_xgb.joblib")
        scorer.explainer = shap.TreeExplainer(scorer.model)
        with open(MODELS_DIR / "severity_meta.json", "r", encoding="utf-8") as f:
            meta = json.load(f)
        scorer.is_trained = meta.get("is_trained", True)
        scorer.metrics = meta.get("metrics", {})
        return scorer
