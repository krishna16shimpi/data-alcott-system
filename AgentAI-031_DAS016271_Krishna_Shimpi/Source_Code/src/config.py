"""Portable configuration and path management for AgentAI-031."""

import json
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
OUTPUT_DIR = BASE_DIR / "output"
LOGS_DIR = BASE_DIR / "logs"
PLAYBOOKS_DIR = BASE_DIR / "playbooks"
CONFIG_DIR = BASE_DIR / "config"
INCIDENT_SUMMARIES_DIR = OUTPUT_DIR / "incident_summaries"
CHARTS_DIR = OUTPUT_DIR / "charts"
SCREENSHOTS_DIR = OUTPUT_DIR / "screenshots"

# Ensure all required directories exist cleanly on import
for _dir in [
    DATA_DIR,
    MODELS_DIR,
    OUTPUT_DIR,
    LOGS_DIR,
    PLAYBOOKS_DIR,
    CONFIG_DIR,
    INCIDENT_SUMMARIES_DIR,
    CHARTS_DIR,
    SCREENSHOTS_DIR,
]:
    _dir.mkdir(parents=True, exist_ok=True)

# Load .env safely if present; never crash if missing
_env_path = BASE_DIR / ".env"
if _env_path.exists():
    load_dotenv(dotenv_path=_env_path, override=False)

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"

SEVERITY_CONFIG_PATH = CONFIG_DIR / "severity.json"

DEFAULT_CONFIG = {
    "severity_weights": {
        "anomaly_score": 0.30,
        "asset_criticality": 0.20,
        "privilege_level": 0.15,
        "ioc_match": 0.20,
        "historical_pattern": 0.15,
    },
    "severity_bands": {"Critical": 85, "High": 70, "Medium": 50, "Low": 0},
    "sla_minutes": {"Critical": 15, "High": 60, "Medium": 240, "Low": 1440},
    "correlation_window_minutes": 15,
    "anomaly_threshold": 0.65,
    "hybrid_weights": {"xgboost": 0.60, "isolation_forest": 0.40},
}


def load_severity_config() -> dict:
    """Load severity, SLA, and threshold configuration from config/severity.json."""
    if SEVERITY_CONFIG_PATH.exists():
        try:
            with open(SEVERITY_CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            return {**DEFAULT_CONFIG, **data}
        except Exception:
            return DEFAULT_CONFIG.copy()
    return DEFAULT_CONFIG.copy()


def save_severity_config(cfg: dict) -> None:
    """Persist updated configuration to config/severity.json."""
    SEVERITY_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(SEVERITY_CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
