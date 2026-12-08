"""Multi-source security event normalizer producing an ECS-style unified schema."""

from __future__ import annotations

import json
from typing import Any
import pandas as pd

from src.config import DATA_DIR

ECS_COLUMNS = [
    "event_id",
    "timestamp",
    "source",
    "event_type",
    "src_ip",
    "dst_ip",
    "user",
    "host",
    "asset_id",
    "action",
    "severity",
    "bytes",
    "domain",
    "file_hash",
    "geo",
    "process",
    "new_device_flag",
    "geo_velocity_kmh",
    "unusual_process",
    "raw",
]

ACTION_TAXONOMY = {
    # Identity
    "LOGIN_SUCCESS": "login",
    "LOGIN_FAILED": "login",
    "MFA_CHALLENGE": "login",
    "LOGOUT": "logout",
    # Endpoint
    "FILE_READ": "file_access",
    "FILE_WRITE": "file_access",
    "PROCESS_START": "process_execution",
    # Firewall
    "ALLOW": "network_connection",
    "DENY": "network_connection",
    "DROP": "network_connection",
    # Cloud
    "API_CALL": "file_access",
    "S3_GET": "file_access",
    "IAM_ASSUME_ROLE": "login",
    # Email
    "EMAIL_DELIVERED": "email_sent",
    "EMAIL_BLOCKED": "email_sent",
    "LINK_CLICKED": "network_connection",
}


class BaseAdapter:
    """Base adapter normalizing source-specific records into ECS format."""

    source_name: str = "Unknown"

    @staticmethod
    def parse_raw(raw_val: Any) -> dict:
        if isinstance(raw_val, dict):
            return raw_val
        if isinstance(raw_val, str) and raw_val.strip():
            try:
                parsed = json.loads(raw_val)
                return parsed if isinstance(parsed, dict) else {"raw_text": raw_val}
            except Exception:
                return {"raw_text": raw_val}
        return {}

    def normalize_row(self, row: dict, host_to_asset: dict[str, str]) -> dict | None:
        try:
            ts = pd.to_datetime(row.get("timestamp"), utc=True, errors="coerce")
            if pd.isna(ts):
                return None

            raw_dict = self.parse_raw(row.get("raw"))
            raw_action = str(row.get("action", "")).strip().upper()
            norm_action = ACTION_TAXONOMY.get(raw_action, "network_connection")
            host = str(row.get("host", "unknown-host") or "unknown-host").strip()
            asset_id = host_to_asset.get(host, "AST-UNKNOWN")

            sev = str(row.get("severity", "Low") or "Low").strip().title()
            if sev not in ("Low", "Medium", "High", "Critical"):
                sev = "Low"

            try:
                n_bytes = max(0, int(float(row.get("bytes", 0) or 0)))
            except (ValueError, TypeError):
                n_bytes = 0

            return {
                "event_id": str(row.get("event_id", "EVT-UNKNOWN")),
                "timestamp": ts,
                "source": self.source_name,
                "event_type": f"{norm_action}:{raw_action.lower() or 'unknown'}",
                "src_ip": str(row.get("src_ip", "0.0.0.0") or "0.0.0.0").strip(),
                "dst_ip": str(row.get("dst_ip", "0.0.0.0") or "0.0.0.0").strip(),
                "user": str(row.get("user", "unknown") or "unknown").strip(),
                "host": host,
                "asset_id": asset_id,
                "action": norm_action,
                "severity": sev,
                "bytes": n_bytes,
                "domain": str(raw_dict.get("domain", "") or "").lower().strip(),
                "file_hash": str(raw_dict.get("file_hash", "") or "").lower().strip(),
                "geo": str(raw_dict.get("geo", "US") or "US").upper().strip(),
                "process": str(raw_dict.get("process", "") or "").lower().strip(),
                "new_device_flag": int(bool(raw_dict.get("new_device", False))),
                "geo_velocity_kmh": float(raw_dict.get("geo_velocity_kmh", 0.0) or 0.0),
                "unusual_process": int(bool(raw_dict.get("unusual_process", False))),
                "raw": json.dumps(raw_dict) if raw_dict else str(row.get("raw", "")),
            }
        except Exception:
            return None


class FirewallAdapter(BaseAdapter):
    source_name = "Firewall"


class EndpointAdapter(BaseAdapter):
    source_name = "Endpoint"


class IdentityAdapter(BaseAdapter):
    source_name = "Identity"


class CloudAdapter(BaseAdapter):
    source_name = "Cloud"


class EmailAdapter(BaseAdapter):
    source_name = "Email"


ADAPTERS: dict[str, BaseAdapter] = {
    "firewall": FirewallAdapter(),
    "endpoint": EndpointAdapter(),
    "identity": IdentityAdapter(),
    "cloud": CloudAdapter(),
    "email": EmailAdapter(),
}


def normalize_events(events_df: pd.DataFrame, assets_df: pd.DataFrame | None = None) -> tuple[pd.DataFrame, int]:
    """Normalize raw multi-source events DataFrame into ECS-style schema.

    Returns (normalized_df, dropped_malformed_count).
    """
    if events_df is None or events_df.empty:
        return pd.DataFrame(columns=ECS_COLUMNS), 0

    host_to_asset: dict[str, str] = {}
    if assets_df is not None and not assets_df.empty and {"hostname", "asset_id"}.issubset(assets_df.columns):
        host_to_asset = dict(zip(assets_df["hostname"].astype(str), assets_df["asset_id"].astype(str)))

    # Fast vectorized path when events already match expected standard tabular format,
    # falling back gracefully for malformed rows.
    records = events_df.to_dict(orient="records")
    normalized_rows = []
    dropped = 0
    for rec in records:
        src_key = str(rec.get("source", "")).strip().lower()
        adapter = ADAPTERS.get(src_key)
        if adapter is None:
            dropped += 1
            continue
        norm = adapter.normalize_row(rec, host_to_asset)
        if norm is None:
            dropped += 1
        else:
            normalized_rows.append(norm)

    if not normalized_rows:
        return pd.DataFrame(columns=ECS_COLUMNS), dropped

    out_df = pd.DataFrame(normalized_rows, columns=ECS_COLUMNS)
    out_df["timestamp"] = pd.to_datetime(out_df["timestamp"], utc=True)
    out_df = out_df.sort_values("timestamp").reset_index(drop=True)
    return out_df, dropped


def normalize_and_save(events_path=None, assets_path=None) -> pd.DataFrame:
    """Load CSVs from data/, normalize to ECS schema, and save to data/events_normalized.parquet."""
    events_path = events_path or (DATA_DIR / "events.csv")
    assets_path = assets_path or (DATA_DIR / "assets.csv")
    events_df = pd.read_csv(events_path)
    assets_df = pd.read_csv(assets_path) if assets_path.exists() else None
    norm_df, dropped = normalize_events(events_df, assets_df)
    out_path = DATA_DIR / "events_normalized.parquet"
    norm_df.to_parquet(out_path, index=False)
    print(f"Normalized {len(norm_df)} events ({dropped} malformed dropped) -> {out_path}")
    return norm_df
