from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from app.core.logger import get_logger

event_logger = get_logger("events")


@dataclass
class FileEvent:
    event_type: str
    path: str
    timestamp: str
    extension: str
    dest_path: str | None = None


class RDRSEventHandler(FileSystemEventHandler):
    """Captures create, modify, rename/move, and delete file events."""

    def __init__(self, on_event=None):
        super().__init__()
        self.count = 0
        self.on_event = on_event

    def _record(self, event_type: str, src_path: str, dest_path: str | None = None) -> None:
        self.count += 1
        target = dest_path or src_path
        ext = Path(target).suffix.lower()
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        record = FileEvent(
            event_type=event_type,
            path=src_path,
            timestamp=ts,
            extension=ext,
            dest_path=dest_path,
        )

        if dest_path:
            msg = f"[#{self.count}] {event_type.upper()} | {src_path} -> {dest_path}"
        else:
            msg = f"[#{self.count}] {event_type.upper()} | {src_path}"

        event_logger.info(msg)
        if self.on_event:
            self.on_event(record)

    def on_created(self, event):
        if not event.is_directory:
            self._record("created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._record("modified", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._record("renamed", event.src_path, event.dest_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._record("deleted", event.src_path)


def start_monitoring(watch_paths: list[str], on_event=None) -> Observer:
    """Start watching all given folders in the background."""
    handler = RDRSEventHandler(on_event=on_event)
    observer = Observer()

    for p in watch_paths:
        folder = Path(p)
        folder.mkdir(parents=True, exist_ok=True)
        observer.schedule(handler, str(folder), recursive=True)

    observer.start()
    return observer