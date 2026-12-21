from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel

from app.core.config import load_config
from app.database.db import (
    AlertRecord,
    EventRecord,
    IncidentRecord,
    ScoreRecord,
    SessionLocal,
    init_db,
)
from app.detectors.process_monitor import snapshot_processes

app = FastAPI(title="RDRS API", version="1.0.0")


class SettingsUpdate(BaseModel):
    simulation_mode: bool | None = None


@app.on_event("startup")
def on_startup():
    init_db()


@app.get("/")
def dashboard():
    return FileResponse(Path("app/dashboard/index.html"))


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/status")
def status():
    db = SessionLocal()
    try:
        latest = db.query(ScoreRecord).order_by(ScoreRecord.id.desc()).first()
        if not latest:
            return {"score": 0, "level": "Normal", "reasons": []}
        return {
            "score": latest.score,
            "level": latest.level,
            "reasons": latest.reasons.split(",") if latest.reasons else [],
            "timestamp": str(latest.timestamp),
        }
    finally:
        db.close()


@app.get("/alerts")
def alerts(limit: int = 20):
    db = SessionLocal()
    try:
        rows = db.query(AlertRecord).order_by(AlertRecord.id.desc()).limit(limit).all()
        return [
            {
                "id": r.id,
                "level": r.level,
                "score": r.score,
                "message": r.message,
                "timestamp": str(r.timestamp),
            }
            for r in rows
        ]
    finally:
        db.close()


@app.get("/events")
def events(limit: int = 50):
    db = SessionLocal()
    try:
        rows = db.query(EventRecord).order_by(EventRecord.id.desc()).limit(limit).all()
        return [
            {
                "id": r.id,
                "event_type": r.event_type,
                "path": r.path,
                "dest_path": r.dest_path,
                "extension": r.extension,
                "entropy": r.entropy,
                "timestamp": str(r.timestamp),
            }
            for r in rows
        ]
    finally:
        db.close()


@app.get("/reports")
def reports(limit: int = 20):
    db = SessionLocal()
    try:
        rows = db.query(IncidentRecord).order_by(IncidentRecord.id.desc()).limit(limit).all()
        return [
            {
                "id": r.id,
                "score": r.score,
                "level": r.level,
                "suspect_process": r.suspect_process,
                "affected_files": r.affected_files.split(",") if r.affected_files else [],
                "quarantine_dir": r.quarantine_dir,
                "timestamp": str(r.timestamp),
            }
            for r in rows
        ]
    finally:
        db.close()


@app.post("/scan")
def scan():
    return {"status": "scan_complete", "top_processes": snapshot_processes(limit=5)}


@app.post("/settings")
def settings(update: SettingsUpdate):
    cfg = load_config()
    return {
        "status": "received",
        "simulation_mode": cfg["response"]["simulation_mode"]
        if update.simulation_mode is None
        else update.simulation_mode,
        "watch_paths": cfg["watch_paths"],
    }