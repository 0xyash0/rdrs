import math
from collections import Counter
from pathlib import Path

SAMPLE_SIZE = 65536  # 64 KB


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of bytes, returning a value from 0.0 to 8.0."""
    if not data:
        return 0.0

    total = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)

    return entropy


def file_entropy(file_path: str | Path, sample_size: int = SAMPLE_SIZE) -> float:
    """Read the first 64 KB of a file and return its Shannon entropy."""
    path = Path(file_path)
    with path.open("rb") as f:
        data = f.read(sample_size)
    return calculate_entropy(data)