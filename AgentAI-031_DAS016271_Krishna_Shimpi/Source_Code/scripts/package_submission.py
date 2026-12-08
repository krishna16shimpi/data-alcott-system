"""Package portable AgentAI-031 submission ZIP strictly under 5 MB."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from src.config import DATA_DIR, OUTPUT_DIR


def build_submission_zip(zip_name: str = "AgentAI-031_StudentID_YourName.zip") -> Path:
    zip_path = BASE_DIR / zip_name

    # Create a compact 500-row sample of events.csv in memory/temp for sample_data/
    events_sample_csv = OUTPUT_DIR / "_events_sample_tmp.csv"
    if (DATA_DIR / "events.csv").exists():
        pd.read_csv(DATA_DIR / "events.csv", nrows=500).to_csv(events_sample_csv, index=False)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        # 1. Report + root requirements.txt
        report_docx = OUTPUT_DIR / "AgentAI-031_Project_Report.docx"
        if report_docx.exists():
            zf.write(report_docx, arcname="AgentAI-031_Project_Report.docx")
        zf.write(BASE_DIR / "requirements.txt", arcname="requirements.txt")

        # 2. Source_Code/ root files
        for fname in ["app.py", "run_setup.py", "README.md", "requirements.txt", ".env.example", ".gitignore"]:
            fpath = BASE_DIR / fname
            if fpath.exists():
                zf.write(fpath, arcname=f"Source_Code/{fname}")

        # 3. Code & config folders
        for folder in ["config", "src", "scripts", "playbooks", "models", "logs"]:
            fdir = BASE_DIR / folder
            if not fdir.exists():
                continue
            for item in fdir.rglob("*"):
                if item.is_file() and "__pycache__" not in item.parts and item.suffix != ".pyc":
                    rel = item.relative_to(BASE_DIR).as_posix()
                    zf.write(item, arcname=f"Source_Code/{rel}")

        # 4. Compact sample_data/ (all reference CSVs + 500-row events_sample.csv)
        for csv_name in [
            "assets.csv", "users.csv", "alerts.csv",
            "threat_intel.csv", "vulnerabilities.csv", "phishing_campaigns.csv",
        ]:
            cpath = DATA_DIR / csv_name
            if cpath.exists():
                zf.write(cpath, arcname=f"Source_Code/sample_data/{csv_name}")
        if events_sample_csv.exists():
            zf.write(events_sample_csv, arcname="Source_Code/sample_data/events_sample.csv")

        # 5. Lightweight output artifacts (CSVs, JSON, CISO PDF/MD, incident summaries)
        for out_name in [
            "incidents_scored.csv", "incidents_candidates.csv", "vuln_priorities.csv",
            "phishing_analytics.csv", "phishing_campaigns_summary.csv", "phishing_repeat_clickers.csv",
            "compliance_mapping.csv", "evaluation_report.json",
            "ciso_weekly_briefing.md", "ciso_weekly_briefing.pdf",
        ]:
            opath = OUTPUT_DIR / out_name
            if opath.exists():
                zf.write(opath, arcname=f"Source_Code/output/{out_name}")

        sum_dir = OUTPUT_DIR / "incident_summaries"
        if sum_dir.exists():
            for item in sum_dir.glob("*.md"):
                zf.write(item, arcname=f"Source_Code/output/incident_summaries/{item.name}")

    if events_sample_csv.exists():
        events_sample_csv.unlink()

    size_mb = zip_path.stat().st_size / (1024 * 1024)
    print(f"Created {zip_path} ({size_mb:.2f} MB)")
    return zip_path


if __name__ == "__main__":
    build_submission_zip()
