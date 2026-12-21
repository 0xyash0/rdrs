from pathlib import Path
import yaml

DEFAULT_CONFIG_PATH = Path("config.yaml")


def load_config(config_path: str | Path = DEFAULT_CONFIG_PATH) -> dict:
    """Load YAML configuration settings from config.yaml."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")

    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)