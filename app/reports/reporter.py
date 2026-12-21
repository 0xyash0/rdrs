import csv
import json
from datetime import datetime
from pathlib import Path
from app.database.db import IncidentRecord, SessionLocal

REPORTS_DIR = Path("reports")
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def generate_reports() -> dict:
    """Export the latest incident record to JSON and CSV reports."""
    db = SessionLocal()
    try:
        incident = db.query(IncidentRecord).order_by(IncidentRecord.id.desc()).first()
        if not incident:
            return {"error": "No incidents found in database"}

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        data = {
            "incident_id": incident.id,
            "timestamp": str(incident.timestamp),
            "level": incident.level,
            "threat_score": incident.score,
            "suspect_process": incident.suspect_process,
            "affected_files": incident.affected_files.split(",") if incident.affected_files else [],
            "quarantine_dir": incident.quarantine_dir,
            "recommendations": [
                "Isolate the suspect process and verify its executable path.",
                "Inspect copied evidence files in the quarantine folder.",
                "Restore affected files from a clean backup if tampering is confirmed.",
            ],
        }

        json_path = REPORTS_DIR / f"incident_{incident.id}_{ts}.json"
        csv_path = REPORTS_DIR / f"incident_{incident.id}_{ts}.csv"

        json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Field", "Value"])
            for k, v in data.items():
                writer.writerow([k, "; ".join(v) if isinstance(v, list) else v])

        return {"json": str(json_path), "csv": str(csv_path)}
    finally:
        db.close()


if __name__ == "__main__":
    print(generate_reports())