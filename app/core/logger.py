from pathlib import Path
from loguru import logger

LOG_DIR = Path("logs")


def setup_logging() -> None:
    """Configure rotating log files for system, events, alerts, errors, and audit."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger.remove()

    # Console output
    logger.add(
        lambda msg: print(msg, end=""),
        format="<green>{time:HH:mm:ss}</green> | <level>{level:<8}</level> | {message}",
        level="INFO",
    )

    # Rotating log files (one per category)
    log_files = {
        "system": "INFO",
        "events": "INFO",
        "alerts": "WARNING",
        "errors": "ERROR",
        "audit": "INFO",
    }

    for name, level in log_files.items():
        logger.add(
            LOG_DIR / f"{name}.log",
            level=level,
            rotation="1 MB",
            retention="7 days",
            filter=lambda record, n=name: record["extra"].get("log_type", "system") == n,
            format="{time:YYYY-MM-DD HH:mm:ss} | {level:<8} | {message}",
        )


def get_logger(log_type: str = "system"):
    """Return a logger bound to one of: system, events, alerts, errors, audit."""
    return logger.bind(log_type=log_type)