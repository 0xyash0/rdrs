import psutil


def snapshot_processes(limit: int = 20) -> list[dict]:
    """Take a snapshot of running processes, skipping protected ones safely."""
    results = []

    for proc in psutil.process_iter(
        ["pid", "name", "cpu_percent", "memory_info", "io_counters", "exe", "ppid"]
    ):
        try:
            info = proc.info
            mem_mb = round(info["memory_info"].rss / (1024 * 1024), 2) if info.get("memory_info") else 0.0
            write_bytes = info["io_counters"].write_bytes if info.get("io_counters") else 0

            parent_name = None
            ppid = info.get("ppid")
            if ppid:
                try:
                    parent_name = psutil.Process(ppid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    parent_name = None

            results.append(
                {
                    "pid": info["pid"],
                    "name": info.get("name") or "unknown",
                    "cpu_percent": float(info.get("cpu_percent") or 0.0),
                    "memory_mb": mem_mb,
                    "write_bytes": int(write_bytes),
                    "exe": info.get("exe"),
                    "parent_name": parent_name,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    results.sort(key=lambda p: p["write_bytes"], reverse=True)
    return results[:limit]