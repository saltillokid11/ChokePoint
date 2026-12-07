"""Connected device discovery, live RX/TX bandwidth monitoring, and service health."""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from .config import NetworkConfig


class NetworkMonitor:
    """Monitors connected Wi-Fi AP clients, live RX/TX rates, and AP services."""

    def __init__(self, cfg: NetworkConfig) -> None:
        self.cfg = cfg
        self._last_rx_bytes: int | None = None
        self._last_tx_bytes: int | None = None
        self._last_sample_time: float | None = None
        self._last_rx_kbps: float = 0.0
        self._last_tx_kbps: float = 0.0

    def _read_iface_bytes(self, iface: str) -> tuple[int, int] | None:
        rx_path = Path(f"/sys/class/net/{iface}/statistics/rx_bytes")
        tx_path = Path(f"/sys/class/net/{iface}/statistics/tx_bytes")
        try:
            rx = int(rx_path.read_text(encoding="utf-8").strip())
            tx = int(tx_path.read_text(encoding="utf-8").strip())
            return rx, tx
        except (OSError, ValueError):
            return None

    def get_bandwidth_rates(self) -> dict[str, Any]:
        """Return live RX/TX KB/s on the AP interface."""
        if self.cfg.dry_run:
            return {
                "interface": self.cfg.ap_interface,
                "rx_kbps": 14.2,
                "tx_kbps": 5.8,
                "available": True,
            }

        counts = self._read_iface_bytes(self.cfg.ap_interface)
        if counts is None:
            return {
                "interface": self.cfg.ap_interface,
                "rx_kbps": 0.0,
                "tx_kbps": 0.0,
                "available": False,
            }

        now = time.monotonic()
        rx, tx = counts
        if self._last_sample_time is not None and self._last_rx_bytes is not None and self._last_tx_bytes is not None:
            dt = now - self._last_sample_time
            if dt >= 0.2:
                rx_delta = max(0, rx - self._last_rx_bytes)
                tx_delta = max(0, tx - self._last_tx_bytes)
                self._last_rx_kbps = round((rx_delta / 1024.0) / dt, 1)
                self._last_tx_kbps = round((tx_delta / 1024.0) / dt, 1)
                self._last_rx_bytes = rx
                self._last_tx_bytes = tx
                self._last_sample_time = now
        else:
            self._last_rx_bytes = rx
            self._last_tx_bytes = tx
            self._last_sample_time = now

        return {
            "interface": self.cfg.ap_interface,
            "rx_kbps": self._last_rx_kbps,
            "tx_kbps": self._last_tx_kbps,
            "available": True,
        }

    def _parse_dnsmasq_leases(self) -> dict[str, dict[str, str]]:
        leases: dict[str, dict[str, str]] = {}
        lease_path = Path(self.cfg.dnsmasq_leases_path)
        if not lease_path.exists():
            return leases
        try:
            for line in lease_path.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = line.strip().split()
                if len(parts) >= 4:
                    _expiry, mac, ip, hostname = parts[:4]
                    leases[mac.lower()] = {
                        "mac": mac.lower(),
                        "ip": ip,
                        "hostname": hostname if hostname != "*" else "unknown",
                    }
        except OSError:
            pass
        return leases

    def _parse_iw_stations(self) -> dict[str, dict[str, str]]:
        stations: dict[str, dict[str, str]] = {}
        try:
            res = subprocess.run(
                ["iw", "dev", self.cfg.ap_interface, "station", "dump"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if res.returncode != 0:
                return stations
            current_mac: str | None = None
            for line in res.stdout.splitlines():
                m_station = re.match(r"^Station\s+([0-9a-fA-F:]{17})", line.strip())
                if m_station:
                    current_mac = m_station.group(1).lower()
                    stations[current_mac] = {"connected": "connected", "signal": ""}
                    continue
                if current_mac:
                    m_time = re.search(r"connected time:\s+(\d+)\s+seconds", line)
                    if m_time:
                        secs = int(m_time.group(1))
                        mins, rem = divmod(secs, 60)
                        hrs, mins = divmod(mins, 60)
                        if hrs > 0:
                            stations[current_mac]["connected"] = f"{hrs}h {mins}m"
                        elif mins > 0:
                            stations[current_mac]["connected"] = f"{mins}m {rem}s"
                        else:
                            stations[current_mac]["connected"] = f"{rem}s"
                    m_sig = re.search(r"signal:\s+(-?\d+\s*dBm)", line)
                    if m_sig:
                        stations[current_mac]["signal"] = m_sig.group(1)
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass
        return stations

    def _parse_ip_neigh(self) -> dict[str, str]:
        neigh: dict[str, str] = {}
        try:
            res = subprocess.run(
                ["ip", "neigh", "show", "dev", self.cfg.ap_interface],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if res.returncode != 0:
                return neigh
            for line in res.stdout.splitlines():
                parts = line.split()
                if "lladdr" in parts:
                    ip = parts[0]
                    mac = parts[parts.index("lladdr") + 1].lower()
                    state = parts[-1]
                    if state not in {"FAILED", "INCOMPLETE"}:
                        neigh[mac] = ip
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass
        return neigh

    def get_connected_devices(self) -> list[dict[str, str]]:
        """List devices connected to the AP with MAC, IP, Hostname, and Connected duration."""
        if self.cfg.dry_run:
            return [
                {
                    "mac": "7a:ad:f0:bb:86:db",
                    "ip": "192.168.60.98",
                    "hostname": "Test-Device-Demo",
                    "connected": "12m 34s",
                }
            ]

        leases = self._parse_dnsmasq_leases()
        stations = self._parse_iw_stations()
        neigh = self._parse_ip_neigh()

        macs = set(stations.keys()) | set(leases.keys()) | set(neigh.keys())
        devices: list[dict[str, str]] = []
        for mac in sorted(macs):
            lease = leases.get(mac, {})
            station = stations.get(mac, {})
            # If iw station dump returned stations, prioritize actively associated clients
            if stations and mac not in stations and mac not in neigh:
                continue
            devices.append(
                {
                    "mac": mac,
                    "ip": lease.get("ip") or neigh.get(mac) or "unknown",
                    "hostname": lease.get("hostname") or "unknown",
                    "connected": station.get("connected") or "lease active",
                }
            )
        return devices

    def get_service_statuses(self) -> dict[str, str]:
        """Check systemd status of hostapd, dnsmasq, nftables, and setup-ifb0."""
        services = ["hostapd", "dnsmasq", "nftables", "setup-ifb0"]
        if self.cfg.dry_run:
            return {svc: "active (dry-run)" for svc in services}

        statuses: dict[str, str] = {}
        for svc in services:
            try:
                res = subprocess.run(
                    ["systemctl", "is-active", svc],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                state = (res.stdout or res.stderr).strip() or "unknown"
                statuses[svc] = state
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
                statuses[svc] = "unavailable"
        return statuses

    def get_available_interfaces(self) -> list[str]:
        """List non-loopback network interfaces visible in /sys/class/net."""
        net_dir = Path("/sys/class/net")
        if not net_dir.exists():
            return []
        return sorted(p.name for p in net_dir.iterdir() if p.name != "lo")
