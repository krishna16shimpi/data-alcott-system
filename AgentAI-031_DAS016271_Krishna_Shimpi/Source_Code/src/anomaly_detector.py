"""Hybrid Anomaly Detection Engine: IsolationForest + XGBoost."""

from __future__ import annotations

import json
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_recall_curve, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from src.config import DATA_DIR, MODELS_DIR, load_severity_config

FEATURE_COLUMNS = [
    "event_rate_1h",
    "distinct_dst_ips_1h",
    "failed_logins_1h",
    "bytes_out_zscore",
    "geo_velocity_kmh",
    "new_device_flag",
    "off_hours_flag",
    "privileged_action",
    "unusual_process",
]


def engineer_features(events_df: pd.DataFrame, users_df: pd.DataFrame | None = None) -> pd.DataFrame:
    """Compute the 9 behavioral & contextual features per event efficiently."""
    if events_df is None or events_df.empty:
        return pd.DataFrame(columns=FEATURE_COLUMNS)

    df = events_df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    df = df.sort_values("timestamp").reset_index(drop=True)

    # Hourly bucket per user for fast O(N) behavioral aggregations
    df["_hour_bucket"] = df["timestamp"].dt.floor("h")

    user_hour_counts = df.groupby(["user", "_hour_bucket"])["event_id"].transform("count").astype(float)
    distinct_dst = df.groupby(["user", "_hour_bucket"])["dst_ip"].transform("nunique").astype(float)

    is_failed_login = df["event_type"].astype(str).str.contains("login_failed", case=False, na=False).astype(int)
    df["_is_fail"] = is_failed_login
    failed_1h = df.groupby(["user", "_hour_bucket"])["_is_fail"].transform("sum").astype(float)

    # Bytes z-score
    bytes_series = np.log1p(df["bytes"].astype(float).clip(lower=0))
    b_mean = float(bytes_series.mean())
    b_std = float(bytes_series.std()) or 1.0
    bytes_z = (bytes_series - b_mean) / b_std

    # Off-hours flag (before 06:00 or >= 20:00 UTC)
    hrs = df["timestamp"].dt.hour
    off_hours = ((hrs < 6) | (hrs >= 20)).astype(int)

    # Privileged action flag
    priv_users = set()
    if users_df is not None and not users_df.empty and {"user_id", "privilege_level"}.issubset(users_df.columns):
        priv_users = set(users_df[users_df["privilege_level"].isin(["Admin", "Power", "Service"])]["user_id"].astype(str))
    is_priv_user = df["user"].astype(str).isin(priv_users)
    is_priv_evt = df["event_type"].astype(str).str.contains("iam_assume_role|process_start", case=False, na=False)
    privileged_action = (is_priv_user & is_priv_evt).astype(int)

    geo_vel = df["geo_velocity_kmh"].astype(float) if "geo_velocity_kmh" in df.columns else pd.Series(0.0, index=df.index)
    new_dev = df["new_device_flag"].astype(int) if "new_device_flag" in df.columns else pd.Series(0, index=df.index)
    unusual_proc = df["unusual_process"].astype(int) if "unusual_process" in df.columns else pd.Series(0, index=df.index)

    feat_df = pd.DataFrame({
        "event_rate_1h": user_hour_counts,
        "distinct_dst_ips_1h": distinct_dst,
        "failed_logins_1h": failed_1h,
        "bytes_out_zscore": bytes_z.round(4),
        "geo_velocity_kmh": geo_vel,
        "new_device_flag": new_dev,
        "off_hours_flag": off_hours,
        "privileged_action": privileged_action,
        "unusual_process": unusual_proc,
    }, index=df.index)
    return feat_df


class HybridAnomalyDetector:
    """Combines IsolationForest (unsupervised) and XGBoost (supervised) risk scores."""

    def __init__(self):
        self.scaler = StandardScaler()
        self.iso_forest = IsolationForest(contamination=0.03, random_state=42, n_estimators=150, n_jobs=-1)
        self.xgb = XGBClassifier(
            n_estimators=150,
            max_depth=5,
            learning_rate=0.08,
            subsample=0.85,
            colsample_bytree=0.85,
            eval_metric="logloss",
            random_state=42,
        )
        self.iso_min: float = -0.5
        self.iso_max: float = 0.5
        self.threshold: float = 0.65
        self.metrics: dict = {}

    def fit_and_evaluate(
        self,
        events_df: pd.DataFrame,
        alerts_df: pd.DataFrame,
        users_df: pd.DataFrame | None = None,
        gt_df: pd.DataFrame | None = None,
    ) -> dict:
        """Train IsolationForest on all events and XGBoost on labeled alerts; evaluate on held-out test split."""
        feat_df = engineer_features(events_df, users_df)
        X_all = feat_df[FEATURE_COLUMNS].to_numpy(dtype=float)
        X_all_scaled = self.scaler.fit_transform(X_all)

        # Unsupervised IsolationForest fit on full event corpus
        self.iso_forest.fit(X_all_scaled)
        raw_scores = -self.iso_forest.decision_function(X_all_scaled)  # higher = more anomalous
        self.iso_min = float(np.percentile(raw_scores, 1))
        self.iso_max = float(np.percentile(raw_scores, 99.5))

        # Map event_id -> feature row for labeled alerts
        events_indexed = events_df.sort_values("timestamp").reset_index(drop=True)
        feat_with_id = feat_df.copy()
        feat_with_id["event_id"] = events_indexed["event_id"].values
        feat_with_id["iso_raw"] = raw_scores

        labeled = alerts_df[["event_id", "true_positive"]].merge(feat_with_id, on="event_id", how="inner")
        X_lbl = labeled[FEATURE_COLUMNS].to_numpy(dtype=float)
        y_lbl = labeled["true_positive"].astype(int).to_numpy()
        iso_lbl = self._normalize_iso(labeled["iso_raw"].to_numpy())

        X_tr, X_te, y_tr, y_te, iso_tr, iso_te = train_test_split(
            X_lbl, y_lbl, iso_lbl, test_size=0.30, random_state=42, stratify=y_lbl
        )

        # Further split training for validation loss tracking & threshold selection
        X_tr_sub, X_val, y_tr_sub, y_val, iso_tr_sub, iso_val = train_test_split(
            X_tr, y_tr, iso_tr, test_size=0.20, random_state=42, stratify=y_tr
        )

        self.xgb.fit(
            X_tr_sub, y_tr_sub,
            eval_set=[(X_tr_sub, y_tr_sub), (X_val, y_val)],
            verbose=False,
        )
        evals_result = self.xgb.evals_result()

        cfg = load_severity_config()
        w_xgb = cfg["hybrid_weights"]["xgboost"]
        w_iso = cfg["hybrid_weights"]["isolation_forest"]

        val_prob = self.xgb.predict_proba(X_val)[:, 1]
        val_risk = w_xgb * val_prob + w_iso * iso_val

        # Tune threshold on PR curve targeting precision >= 0.80 with maximum recall
        prec_curve, rec_curve, thresh_curve = precision_recall_curve(y_val, val_risk)
        best_thresh = 0.50
        best_f1 = -1.0
        for p, r, t in zip(prec_curve[:-1], rec_curve[:-1], thresh_curve):
            if p >= 0.80 and (p + r) > 0:
                f1 = 2 * p * r / (p + r)
                if f1 > best_f1:
                    best_f1 = f1
                    best_thresh = float(t)
        self.threshold = round(best_thresh, 4)

        # Out-of-sample test evaluation
        test_prob = self.xgb.predict_proba(X_te)[:, 1]
        test_risk = w_xgb * test_prob + w_iso * iso_te
        y_pred = (test_risk >= self.threshold).astype(int)

        # Also evaluate on full event corpus if gt_df provided
        full_eval = {}
        if gt_df is not None and not gt_df.empty:
            scored_all = self.predict_risk(events_df, users_df, precomputed_features=feat_df)
            merged_gt = scored_all[["event_id", "risk_score", "is_anomaly"]].merge(gt_df, on="event_id", how="inner")
            y_true_all = merged_gt["is_malicious"].astype(int).to_numpy()
            y_pred_all = merged_gt["is_anomaly"].astype(int).to_numpy()
            full_eval = {
                "full_corpus_precision": round(float(precision_score(y_true_all, y_pred_all, zero_division=0)), 4),
                "full_corpus_recall": round(float(recall_score(y_true_all, y_pred_all, zero_division=0)), 4),
                "full_corpus_f1": round(float(f1_score(y_true_all, y_pred_all, zero_division=0)), 4),
            }

        cm = confusion_matrix(y_te, y_pred).tolist()
        self.metrics = {
            "precision": round(float(precision_score(y_te, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_te, y_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_te, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_te, test_risk)), 4),
            "threshold": self.threshold,
            "confusion_matrix": cm,
            "test_size": int(len(y_te)),
            "train_logloss": [round(float(x), 4) for x in evals_result["validation_0"]["logloss"]],
            "val_logloss": [round(float(x), 4) for x in evals_result["validation_1"]["logloss"]],
            "feature_importances": {
                col: round(float(imp), 4) for col, imp in zip(FEATURE_COLUMNS, self.xgb.feature_importances_)
            },
            **full_eval,
        }
        return self.metrics

    def _normalize_iso(self, raw_scores: np.ndarray) -> np.ndarray:
        denom = (self.iso_max - self.iso_min) if (self.iso_max > self.iso_min) else 1.0
        return np.clip((raw_scores - self.iso_min) / denom, 0.0, 1.0)

    def predict_risk(
        self,
        events_df: pd.DataFrame,
        users_df: pd.DataFrame | None = None,
        threshold: float | None = None,
        precomputed_features: pd.DataFrame | None = None,
    ) -> pd.DataFrame:
        """Return events_df sorted by timestamp with risk_score, supervised_prob, anomaly_score, is_anomaly."""
        if events_df is None or events_df.empty:
            return pd.DataFrame()

        df = events_df.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
        df = df.sort_values("timestamp").reset_index(drop=True)

        feat_df = precomputed_features if precomputed_features is not None else engineer_features(df, users_df)
        X = feat_df[FEATURE_COLUMNS].to_numpy(dtype=float)
        X_scaled = self.scaler.transform(X)

        raw_iso = -self.iso_forest.decision_function(X_scaled)
        norm_iso = self._normalize_iso(raw_iso)
        sup_prob = self.xgb.predict_proba(X)[:, 1]

        cfg = load_severity_config()
        w_xgb = cfg["hybrid_weights"]["xgboost"]
        w_iso = cfg["hybrid_weights"]["isolation_forest"]
        risk = np.clip(w_xgb * sup_prob + w_iso * norm_iso, 0.0, 1.0)

        thresh = self.threshold if threshold is None else float(threshold)
        df["supervised_prob"] = np.round(sup_prob, 4)
        df["iso_anomaly_score"] = np.round(norm_iso, 4)
        df["risk_score"] = np.round(risk, 4)
        df["is_anomaly"] = (risk >= thresh).astype(int)
        for col in FEATURE_COLUMNS:
            df[col] = feat_df[col].values
        return df

    def save(self) -> None:
        joblib.dump(self.iso_forest, MODELS_DIR / "isolation_forest.joblib")
        joblib.dump(self.xgb, MODELS_DIR / "xgboost_detector.joblib")
        joblib.dump(self.scaler, MODELS_DIR / "scaler.joblib")
        meta = {
            "iso_min": self.iso_min,
            "iso_max": self.iso_max,
            "threshold": self.threshold,
            "metrics": self.metrics,
        }
        with open(MODELS_DIR / "detector_meta.json", "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2)

    @classmethod
    def load(cls) -> "HybridAnomalyDetector":
        det = cls()
        det.iso_forest = joblib.load(MODELS_DIR / "isolation_forest.joblib")
        det.xgb = joblib.load(MODELS_DIR / "xgboost_detector.joblib")
        det.scaler = joblib.load(MODELS_DIR / "scaler.joblib")
        with open(MODELS_DIR / "detector_meta.json", "r", encoding="utf-8") as f:
            meta = json.load(f)
        det.iso_min = meta["iso_min"]
        det.iso_max = meta["iso_max"]
        det.threshold = meta["threshold"]
        det.metrics = meta.get("metrics", {})
        return det
