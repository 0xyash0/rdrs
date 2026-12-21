import os
from app.core.entropy import calculate_entropy
from app.core.scorer import calculate_threat_score
from app.detectors.detection_engine import DetectionEngine


def test_entropy_low_vs_high():
    low = calculate_entropy(b"hello world " * 200)
    high = calculate_entropy(os.urandom(10000))
    assert low < 5.0
    assert high > 7.5


def test_threat_scoring_bands():
    normal = calculate_threat_score(False, False, False)
    warning = calculate_threat_score(True, False, False)
    critical = calculate_threat_score(True, True, True)
    assert normal.level == "Normal" and normal.score == 0
    assert warning.level == "Warning" and warning.score == 40
    assert critical.level == "Critical" and critical.score == 95


def test_integration_burst_detection():
    engine = DetectionEngine(
        {
            "window_seconds": 60,
            "files_modified_per_minute": 10,
            "renames_per_minute": 5,
            "extension_changes_per_minute": 5,
            "high_entropy": 7.0,
        }
    )
    for i in range(12):
        engine.add_event("modified", f"doc_{i}.txt", entropy=7.9)
    for i in range(6):
        metrics = engine.add_event("renamed", f"doc_{i}.txt", f"doc_{i}.locked")

    result = calculate_threat_score(
        metrics.rapid_encryption,
        metrics.mass_rename,
        metrics.high_entropy,
    )
    assert metrics.rapid_encryption is True
    assert metrics.mass_rename is True
    assert metrics.high_entropy is True
    assert result.level == "Critical"