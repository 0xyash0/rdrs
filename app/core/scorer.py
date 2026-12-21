import shutil
from dataclasses import dataclass
from pathlib import Path

from app.core.logger import get_logger
from app.database.db import AlertRecord, IncidentRecord, ScoreRecord, SessionLocal

alert_log = get_logger("alerts")
audit_log = get_logger("audit")


@dataclass
class ThreatResult:
    score: int
    level: str
    reasons: list[str]


def calculate_threat_score(
    rapid_encryption: bool,
    mass_rename: bool,
    high_entropy: bool,
    cpu_spike: bool = False,
    unknown_program: bool = False,
    weights: dict | None = None,
    levels: dict | None = None,
) -> ThreatResult:
    """Combine triggered detection signals into a 0-100 threat score."""
    w = weights or {
        "rapid_encryption": 40,
        "mass_rename": 30,
        "high_entropy": 25,
        "cpu_spike": 15,
        "unknown_program": 10,
    }
    lv = levels or {"warning": 40, "critical": 70}

    score = 0
    reasons = []

    if rapid_encryption:
        score += w.get("rapid_encryption", 40)
        reasons.append("rapid_encryption")
    if mass_rename:
        score += w.get("mass_rename", 30)
        reasons.append("mass_rename")
    if high_entropy:
        score += w.get("high_entropy", 25)
        reasons.append("high_entropy")
    if cpu_spike:
        score += w.get("cpu_spike", 15)
        reasons.append("cpu_spike")
    if unknown_program:
        score += w.get("unknown_program", 10)
        reasons.append("unknown_program")

    score = min(score, 100)

    if score >= lv.get("critical", 70):
        level = "Critical"
    elif score >= lv.get("warning", 40):
        level = "Warning"
    else:
        level = "Normal"

    return ThreatResult(score=score, level=level, reasons=reasons)


def copy_evidence(affected_files: list[str], quarantine_dir: str) -> list[str]:
    """Copy affected files to quarantine without modifying or deleting originals."""
    dest_dir = Path(quarantine_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    copied = []

    for file_path in affected_files:
        src = Path(file_path)
        if src.exists() and src.is_file():
            target = dest_dir / src.name
            shutil.copy2(src, target)
            copied.append(str(target))

    return copied


def handle_threat(
    result: ThreatResult,
    affected_files: list[str],
    suspect_process: str = "unknown",
    quarantine_dir: str = "./data/quarantine",
    simulation_mode: bool = True,
) -> None:
    """Record score, log alerts, and on Critical create an incident + copy evidence."""
    db = SessionLocal()
    try:
        db.add(
            ScoreRecord(
                score=result.score,
                level=result.level,
                reasons=",".join(result.reasons),
            )
        )

        if result.level in ("Warning", "Critical"):
            msg = f"{result.level.upper()} | Score={result.score} | Signals={result.reasons} | Suspect={suspect_process}"
            db.add(AlertRecord(level=result.level, score=result.score, message=msg))
            alert_log.warning(msg)

        if result.level == "Critical":
            copied = copy_evidence(affected_files, quarantine_dir)
            db.add(
                IncidentRecord(
                    score=result.score,
                    level=result.level,
                    suspect_process=suspect_process,
                    affected_files=",".join(affected_files),
                    quarantine_dir=quarantine_dir,
                )
            )
            mode_note = "SIMULATION MODE (no process terminated)" if simulation_mode else "ACTIVE"
            audit_log.info(
                f"INCIDENT CREATED | Score={result.score} | Copied {len(copied)} evidence file(s) to {quarantine_dir} | {mode_note}"
            )

        db.commit()
    finally:
        db.close()