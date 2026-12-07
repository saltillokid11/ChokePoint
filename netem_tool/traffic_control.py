"""Linux Traffic Control (tc) wrapper for bandwidth, latency, jitter, loss, and impairments."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import asdict, dataclass
from typing import Any

from .config import NetworkConfig


@dataclass
class ThrottleSettings:
    """Network emulation parameters."""

    download_mbps: float = 0.0
    upload_mbps: float = 0.0
    delay_ms: float = 0.0
    jitter_ms: float = 0.0
    loss_pct: float = 0.0
    reorder_pct: float = 0.0
    duplicate_pct: float = 0.0
    corrupt_pct: float = 0.0

    def validate(self) -> None:
        checks = [
            ("download_mbps", self.download_mbps, 0.0, 10000.0),
            ("upload_mbps", self.upload_mbps, 0.0, 10000.0),
            ("delay_ms", self.delay_ms, 0.0, 30000.0),
            ("jitter_ms", self.jitter_ms, 0.0, 10000.0),
            ("loss_pct", self.loss_pct, 0.0, 100.0),
            ("reorder_pct", self.reorder_pct, 0.0, 100.0),
            ("duplicate_pct", self.duplicate_pct, 0.0, 100.0),
            ("corrupt_pct", self.corrupt_pct, 0.0, 100.0),
        ]
        for name, val, lo, hi in checks:
            if val < lo or val > hi:
                raise ValueError(f"{name} must be between {lo} and {hi} (got {val})")

    def is_empty(self) -> bool:
        return all(
            v == 0
            for v in (
                self.download_mbps,
                self.upload_mbps,
                self.delay_ms,
                self.jitter_ms,
                self.loss_pct,
                self.reorder_pct,
                self.duplicate_pct,
                self.corrupt_pct,
            )
        )

    def summary_str(self) -> str:
        parts: list[str] = []
        if self.download_mbps > 0:
            parts.append(f"Down={self.download_mbps:g}Mbps")
        if self.upload_mbps > 0:
            parts.append(f"Up={self.upload_mbps:g}Mbps")
        if self.delay_ms > 0:
            parts.append(f"Delay={self.delay_ms:g}ms")
        if self.jitter_ms > 0:
            parts.append(f"Jitter={self.jitter_ms:g}ms")
        if self.loss_pct > 0:
            parts.append(f"Loss={self.loss_pct:g}%")
        if self.reorder_pct > 0:
            parts.append(f"Reorder={self.reorder_pct:g}%")
        if self.duplicate_pct > 0:
            parts.append(f"Dup={self.duplicate_pct:g}%")
        if self.corrupt_pct > 0:
            parts.append(f"Corrupt={self.corrupt_pct:g}%")
        return ", ".join(parts) if parts else "None (unthrottled)"

    def to_dict(self) -> dict[str, float]:
        return asdict(self)


class TrafficController:
    """Applies and inspects tc HTB/TBF/netem rules on IFB and WAN interfaces."""

    def __init__(self, cfg: NetworkConfig) -> None:
        self.cfg = cfg
        self.current_settings = ThrottleSettings()

    def _tc_prefix(self) -> list[str]:
        tc_bin = shutil.which("tc") or "/usr/sbin/tc"
        if os.geteuid() == 0:
            return [tc_bin]
        return ["sudo", "-n", tc_bin]

    def _run_cmd(self, cmd: list[str], ignore_errors: bool = False) -> tuple[bool, str]:
        if self.cfg.dry_run:
            return True, f"[dry-run] {' '.join(cmd)}"
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            output = (res.stdout + "\n" + res.stderr).strip()
            if res.returncode != 0 and not ignore_errors:
                return False, output or f"Command failed with exit code {res.returncode}"
            return True, output
        except FileNotFoundError as exc:
            return False, f"Required binary not found: {exc}"
        except subprocess.TimeoutExpired:
            return False, f"Command timed out: {' '.join(cmd)}"

    def ifb_exists(self) -> bool:
        if self.cfg.dry_run:
            return True
        return os.path.exists(f"/sys/class/net/{self.cfg.ifb_interface}")

    def _build_netem_args(self, settings: ThrottleSettings) -> list[str]:
        args: list[str] = []
        delay = settings.delay_ms
        # tc netem requires non-zero delay when jitter or reorder is specified
        if (settings.jitter_ms > 0 or settings.reorder_pct > 0) and delay <= 0:
            delay = 1.0

        if delay > 0:
            args.extend(["delay", f"{delay:g}ms"])
            if settings.jitter_ms > 0:
                args.extend([f"{settings.jitter_ms:g}ms", "distribution", "normal"])
        if settings.loss_pct > 0:
            args.extend(["loss", f"{settings.loss_pct:g}%"])
        if settings.reorder_pct > 0:
            args.extend(["reorder", f"{settings.reorder_pct:g}%", "50%"])
        if settings.duplicate_pct > 0:
            args.extend(["duplicate", f"{settings.duplicate_pct:g}%"])
        if settings.corrupt_pct > 0:
            args.extend(["corrupt", f"{settings.corrupt_pct:g}%"])
        return args

    def clear_shaping(self) -> dict[str, Any]:
        """Clear download (ifb0) and upload (wan root) qdiscs while preserving ingress mirror."""
        tc = self._tc_prefix()
        commands_run: list[str] = []

        # Clear ifb0 root qdisc
        cmd_ifb = [*tc, "qdisc", "del", "dev", self.cfg.ifb_interface, "root"]
        self._run_cmd(cmd_ifb, ignore_errors=True)
        commands_run.append(" ".join(cmd_ifb))

        # Clear WAN root qdisc (leaves ingress mirroring qdisc ffff: intact)
        cmd_wan = [*tc, "qdisc", "del", "dev", self.cfg.wan_interface, "root"]
        self._run_cmd(cmd_wan, ignore_errors=True)
        commands_run.append(" ".join(cmd_wan))

        self.current_settings = ThrottleSettings()
        return {
            "ok": True,
            "message": "All network throttling cleared",
            "settings": self.current_settings.to_dict(),
            "commands": commands_run,
        }

    def apply_settings(self, settings: ThrottleSettings) -> dict[str, Any]:
        """Apply download (ifb0 HTB+netem) and upload (WAN TBF) rules."""
        settings.validate()
        self.clear_shaping()

        if settings.is_empty():
            return {
                "ok": True,
                "message": "All settings are 0 — throttling cleared",
                "settings": self.current_settings.to_dict(),
                "commands": [],
            }

        if not self.ifb_exists():
            return {
                "ok": False,
                "message": (
                    f"Interface {self.cfg.ifb_interface} not found. "
                    "Run setup.sh or 'ap-boot' to initialize IFB ingress mirroring."
                ),
                "settings": self.current_settings.to_dict(),
                "commands": [],
            }

        tc = self._tc_prefix()
        commands_run: list[str] = []
        netem_args = self._build_netem_args(settings)

        # 1. Download path on IFB interface: HTB (bandwidth) + netem (impairments)
        if settings.download_mbps > 0 and netem_args:
            rate = f"{settings.download_mbps:g}mbit"
            cmds = [
                [*tc, "qdisc", "add", "dev", self.cfg.ifb_interface, "root", "handle", "1:", "htb", "default", "10"],
                [*tc, "class", "add", "dev", self.cfg.ifb_interface, "parent", "1:", "classid", "1:10", "htb", "rate", rate, "ceil", rate],
                [*tc, "qdisc", "add", "dev", self.cfg.ifb_interface, "parent", "1:10", "handle", "10:", "netem", *netem_args],
            ]
        elif settings.download_mbps > 0:
            rate = f"{settings.download_mbps:g}mbit"
            cmds = [
                [*tc, "qdisc", "add", "dev", self.cfg.ifb_interface, "root", "handle", "1:", "htb", "default", "10"],
                [*tc, "class", "add", "dev", self.cfg.ifb_interface, "parent", "1:", "classid", "1:10", "htb", "rate", rate, "ceil", rate],
            ]
        elif netem_args:
            cmds = [
                [*tc, "qdisc", "add", "dev", self.cfg.ifb_interface, "root", "netem", *netem_args],
            ]
        else:
            cmds = []

        # 2. Upload path on WAN interface root: TBF bandwidth cap
        if settings.upload_mbps > 0:
            up_rate = f"{settings.upload_mbps:g}mbit"
            # Burst scaled sensibly for rate (minimum 32kbit)
            burst_kbit = max(32, int(settings.upload_mbps * 16))
            cmds.append(
                [
                    *tc,
                    "qdisc",
                    "add",
                    "dev",
                    self.cfg.wan_interface,
                    "root",
                    "tbf",
                    "rate",
                    up_rate,
                    "burst",
                    f"{burst_kbit}kbit",
                    "latency",
                    "400ms",
                ]
            )

        for cmd in cmds:
            ok, out = self._run_cmd(cmd)
            commands_run.append(" ".join(cmd))
            if not ok:
                # Roll back partial rules on failure
                self.clear_shaping()
                return {
                    "ok": False,
                    "message": f"Failed applying tc rule: {out}",
                    "settings": self.current_settings.to_dict(),
                    "commands": commands_run,
                }

        self.current_settings = settings
        return {
            "ok": True,
            "message": f"Network settings applied: {settings.summary_str()}",
            "settings": self.current_settings.to_dict(),
            "commands": commands_run,
        }

    def get_tc_rules(self) -> dict[str, Any]:
        """Return active tc qdisc/class/filter output for IFB and WAN interfaces."""
        if self.cfg.dry_run:
            summary = self.current_settings.summary_str()
            return {
                "ifb_exists": True,
                "ifb_qdisc": f"[dry-run] {self.cfg.ifb_interface}: {summary}",
                "wan_qdisc": f"[dry-run] {self.cfg.wan_interface}: {summary}",
                "wan_ingress_filter": f"[dry-run] {self.cfg.wan_interface} ingress -> {self.cfg.ifb_interface}",
            }

        tc = self._tc_prefix()
        _, ifb_qdisc = self._run_cmd([*tc, "qdisc", "show", "dev", self.cfg.ifb_interface], ignore_errors=True)
        _, ifb_class = self._run_cmd([*tc, "class", "show", "dev", self.cfg.ifb_interface], ignore_errors=True)
        _, wan_qdisc = self._run_cmd([*tc, "qdisc", "show", "dev", self.cfg.wan_interface], ignore_errors=True)
        _, wan_filter = self._run_cmd([*tc, "filter", "show", "dev", self.cfg.wan_interface, "parent", "ffff:"], ignore_errors=True)

        ifb_combined = "\n".join(p for p in (ifb_qdisc, ifb_class) if p).strip()
        return {
            "ifb_exists": self.ifb_exists(),
            "ifb_qdisc": ifb_combined or "(none)",
            "wan_qdisc": wan_qdisc or "(none)",
            "wan_ingress_filter": wan_filter or "(no ingress mirror active)",
        }
