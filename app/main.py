import argparse
import time

from app.core.config import load_config
from app.core.logger import setup_logging, get_logger
from app.detectors.file_monitor import start_monitoring


def main():
    setup_logging()
    sys_log = get_logger("system")

    parser = argparse.ArgumentParser(description="RDRS - Ransomware Detection & Response System")
    parser.add_argument("--watch", nargs="*", help="Folder(s) to watch (overrides config.yaml)")
    args = parser.parse_args()

    cfg = load_config()
    watch_paths = args.watch if args.watch else cfg["watch_paths"]

    sys_log.info(f"Starting RDRS file monitor on: {watch_paths}")
    sys_log.info("Press Ctrl+C to stop.")

    observer = start_monitoring(watch_paths)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sys_log.info("Stopping RDRS...")
        observer.stop()
    observer.join()


if __name__ == "__main__":
    main()
