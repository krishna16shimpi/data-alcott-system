"""One-command setup & evaluation runner for AgentAI-031 Cybersecurity Platform."""

from __future__ import annotations

import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from src.evaluator import run_all_evaluations
from src.pipeline import run_full_pipeline


def main() -> None:
    force = "--force" in sys.argv
    print("=== AgentAI-031: Running End-to-End Pipeline ===")
    pipe_res = run_full_pipeline(force_regen=force)
    print(f"Processed {pipe_res['events_count']:,} events -> {pipe_res['incidents_count']} correlated incidents.")

    print("\n=== AgentAI-031: Running Evaluation, Edge Cases & Chart Generation ===")
    eval_res = run_all_evaluations()
    print(json.dumps({
        "anomaly_detector": {
            k: eval_res["anomaly_detector"].get(k)
            for k in ("precision", "recall", "f1", "roc_auc", "threshold")
        },
        "correlation": eval_res["correlation"],
        "severity_scorer": {
            k: eval_res["severity_scorer"].get(k)
            for k in ("band_agreement", "within_10_agreement", "r2_score")
        },
        "baseline_vs_hybrid": eval_res["baseline_vs_hybrid"],
        "genai_rubrics": eval_res["genai_rubrics"],
        "targets_passed": eval_res["targets_passed"],
    }, indent=2))


if __name__ == "__main__":
    main()
