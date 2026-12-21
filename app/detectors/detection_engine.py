import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path


@dataclass
class DetectionMetrics:
    files_modified: int
    renames: int
    extension_changes: int
    avg_entropy: float
    rapid_encryption: bool
    mass_rename: bool
    high_entropy: bool
    affected_files: list[str]


class DetectionEngine:
    """Analyzes file events inside a sliding time window to spot ransomware bursts."""

    def __init__(self, thresholds: dict):
        self.window_seconds = thresholds.get("window_seconds", 60)
        self.mod_threshold = thresholds.get("files_modified_per_minute", 10)
        self.rename_threshold = thresholds.get("renames_per_minute", 5)
        self.ext_threshold = thresholds.get("extension_changes_per_minute", 5)
        self.entropy_threshold = thresholds.get("high_entropy", 7.0)
        self.events = deque()

    def add_event(
        self,
        event_type: str,
        path: str,
        dest_path: str | None = None,
        entropy: float | None = None,
        timestamp: float | None = None,
    ) -> DetectionMetrics:
        """Record a new event, prune old ones, and recompute window metrics."""
        now = timestamp if timestamp is not None else time.time()
        ext_changed = False

        if event_type == "renamed" and dest_path:
            old_ext = Path(path).suffix.lower()
            new_ext = Path(dest_path).suffix.lower()
            ext_changed = old_ext != new_ext

        self.events.append(
            {
                "time": now,
                "type": event_type,
                "path": dest_path or path,
                "ext_changed": ext_changed,
                "entropy": entropy,
            }
        )

        # Drop events older than the sliding window
        cutoff = now - self.window_seconds
        while self.events and self.events[0]["time"] < cutoff:
            self.events.popleft()

        return self.evaluate()

    def evaluate(self) -> DetectionMetrics:
        """Compute counters and check them against config thresholds."""
        files_modified = 0
        renames = 0
        extension_changes = 0
        entropies = []
        affected = set()

        for ev in self.events:
            if ev["type"] in ("modified", "created"):
                files_modified += 1
                affected.add(ev["path"])
            elif ev["type"] == "renamed":
                renames += 1
                affected.add(ev["path"])
                if ev["ext_changed"]:
                    extension_changes += 1

            if ev["entropy"] is not None:
                entropies.append(ev["entropy"])

        avg_entropy = round(sum(entropies) / len(entropies), 2) if entropies else 0.0

        return DetectionMetrics(
            files_modified=files_modified,
            renames=renames,
            extension_changes=extension_changes,
            avg_entropy=avg_entropy,
            rapid_encryption=files_modified >= self.mod_threshold,
            mass_rename=(renames >= self.rename_threshold or extension_changes >= self.ext_threshold),
            high_entropy=avg_entropy >= self.entropy_threshold,
            affected_files=sorted(affected),
        )