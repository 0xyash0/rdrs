# RDRS — Ransomware Detection and Response System

A modular, rule-based defensive cybersecurity tool that monitors file-system and process activity in real time, calculates Shannon entropy, scores threats (0–100), exposes a FastAPI REST API with a live dark-theme dashboard, and generates JSON/CSV incident reports.

## Architecture
- app/core/ — Config loader (config.yaml), rotating logger, Shannon entropy detector, weighted threat scorer, and simulation-mode response handler.
- app/detectors/ — Real-time watchdog file monitor, psutil process snapshots, and 60-second sliding-window detection engine.
- app/database/ — SQLAlchemy + SQLite (data/rdrs.db) models for events, processes, scores, alerts, and incidents.
- app/api/ — FastAPI backend (/health, /status, /alerts, /events, /reports, /scan, /settings).
- app/dashboard/ — Auto-refreshing HTML/JS dark-theme dashboard served at /.
- app/reports/ — JSON and CSV incident report generator.
- tests/ — Unit and integration tests (pytest).

## Setup & Run (Windows)
1. Create and activate the virtual environment:
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
2. Start API & Dashboard:
   uvicorn app.api.main:app --reload (then open http://127.0.0.1:8000/)
3. Start File Monitor:
   python -m app.main --watch ./data/sandbox
4. Run Safe Simulation:
   python simulate_attack.py
5. Generate Reports:
   python -m app.reports.reporter
6. Run Tests:
   python -m pytest --cov=app
7. Docker:
   docker compose up

## Safety Note
Strictly defensive and educational. Runs in simulation mode by default (evidence files are copied to data/quarantine/; originals are untouched and no processes are terminated). Test only inside data/sandbox/.