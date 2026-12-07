"""Configuration management for the Linux Network Emulator."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config.json"


@dataclass
class NetworkConfig:
    """Runtime configuration for network interfaces, AP, capture, and Web UI."""

    wan_interface: str = "eth0"
    ap_interface: str = "wlan0"
    ifb_interface: str = "ifb0"
    ap_ssid: str = "ChokePointAP"
    ap_ip: str = "192.168.60.1"
    ap_subnet: str = "192.168.60.0/24"
    dhcp_range_start: str = "192.168.60.50"
    dhcp_range_end: str = "192.168.60.150"
    dnsmasq_leases_path: str = "/var/lib/misc/dnsmasq.leases"
    sessions_dir: str = str(PROJECT_ROOT / "sessions")
    web_host: str = "0.0.0.0"
    web_port: int = 8080
    mitm_port: int = 8081
    mitm_web_port: int = 8082
    dry_run: bool = False
    presets: dict[str, dict[str, float]] = field(
        default_factory=lambda: {
            "good": {
                "download_mbps": 10.0,
                "upload_mbps": 5.0,
                "delay_ms": 50.0,
                "jitter_ms": 10.0,
                "loss_pct": 1.0,
                "reorder_pct": 0.0,
                "duplicate_pct": 0.0,
                "corrupt_pct": 0.0,
            },
            "bad": {
                "download_mbps": 8.0,
                "upload_mbps": 2.0,
                "delay_ms": 250.0,
                "jitter_ms": 50.0,
                "loss_pct": 3.0,
                "reorder_pct": 0.0,
                "duplicate_pct": 0.0,
                "corrupt_pct": 0.0,
            },
        }
    )

    def ensure_sessions_dir(self) -> Path:
        path = Path(self.sessions_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_config(config_path: Path | None = None) -> NetworkConfig:
    """Load configuration from config.json with environment variable overrides."""
    path = config_path or Path(os.environ.get("NETEM_CONFIG", DEFAULT_CONFIG_PATH))
    data: dict[str, Any] = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            data = {}

    cfg = NetworkConfig()
    for key, value in data.items():
        if hasattr(cfg, key):
            setattr(cfg, key, value)

    # Environment overrides
    env_map = {
        "NETEM_WAN_IFACE": "wan_interface",
        "NETEM_AP_IFACE": "ap_interface",
        "NETEM_IFB_IFACE": "ifb_interface",
        "NETEM_AP_SSID": "ap_ssid",
        "NETEM_SESSIONS_DIR": "sessions_dir",
        "NETEM_WEB_HOST": "web_host",
    }
    for env_key, attr in env_map.items():
        if os.environ.get(env_key):
            setattr(cfg, attr, os.environ[env_key])

    if os.environ.get("NETEM_WEB_PORT"):
        try:
            cfg.web_port = int(os.environ["NETEM_WEB_PORT"])
        except ValueError:
            pass

    if os.environ.get("NETEM_DRY_RUN", "").lower() in {"1", "true", "yes"}:
        cfg.dry_run = True

    # Resolve relative sessions_dir against project root
    sessions_path = Path(cfg.sessions_dir)
    if not sessions_path.is_absolute():
        cfg.sessions_dir = str((PROJECT_ROOT / sessions_path).resolve())

    return cfg


def save_config(cfg: NetworkConfig, config_path: Path | None = None) -> Path:
    """Persist configuration to config.json."""
    path = config_path or Path(os.environ.get("NETEM_CONFIG", DEFAULT_CONFIG_PATH))
    path.write_text(json.dumps(cfg.to_dict(), indent=2) + "\n", encoding="utf-8")
    return path
