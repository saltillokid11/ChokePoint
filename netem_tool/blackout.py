"""Intermittent network blackout / complete drop simulator using an isolated nftables table.

Uses a dedicated `inet netem_blackout` nftables table (priority -10 on forward hook)
so blackouts drop 100% of forwarded AP client traffic cleanly without disturbing
active `tc` bandwidth/latency/jitter/loss rules.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from typing import Any, Callable

from .config import NetworkConfig


class BlackoutSimulator:
    """Simulates periodic or one-shot complete network drops for AP clients."""

    TABLE_NAME = "netem_blackout"

    def __init__(self, cfg: NetworkConfig, on_log: Callable[[str, str], None] | None = None) -> None:
        self.cfg = cfg
        self._on_log = on_log or (lambda _lvl, _msg: None)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._running = False
        self._in_blackout = False
        self._drop_sec: float = 5.0
        self._interval_sec: float = 30.0
        self._max_cycles: int = 0  # 0 = infinite
        self._cycles_completed: int = 0
        self._phase_ends_at: float | None = None

    def _nft_prefix(self) -> list[str]:
        nft_bin = shutil.which("nft") or "/usr/sbin/nft"
        return [nft_bin] if os.geteuid() == 0 else ["sudo", "-n", nft_bin]

    def _run_nft(self, args: list[str], ignore_errors: bool = False) -> tuple[bool, str]:
        cmd = [*self._nft_prefix(), *args]
        if self.cfg.dry_run:
            return True, f"[dry-run] {' '.join(cmd)}"
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            out = (res.stdout + "\n" + res.stderr).strip()
            if res.returncode != 0 and not ignore_errors:
                return False, out or f"nft exited with code {res.returncode}"
            return True, out
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            return False, str(exc)

    def _enable_drop(self) -> tuple[bool, str]:
        ap = self.cfg.ap_interface
        # Clean slate first
        self._run_nft(["delete", "table", "inet", self.TABLE_NAME], ignore_errors=True)
        steps = [
            ["add", "table", "inet", self.TABLE_NAME],
            ["add", "chain", "inet", self.TABLE_NAME, "forward", "{ type filter hook forward priority -10; policy accept; }"],
            ["add", "rule", "inet", self.TABLE_NAME, "forward", "iifname", ap, "drop"],
            ["add", "rule", "inet", self.TABLE_NAME, "forward", "oifname", ap, "drop"],
        ]
        for step in steps:
            ok, out = self._run_nft(step)
            if not ok:
                self._run_nft(["delete", "table", "inet", self.TABLE_NAME], ignore_errors=True)
                return False, out
        return True, "Blackout rules active"

    def _disable_drop(self) -> None:
        self._run_nft(["delete", "table", "inet", self.TABLE_NAME], ignore_errors=True)

    def start_loop(self, drop_sec: float = 5.0, interval_sec: float = 30.0, cycles: int = 0) -> dict[str, Any]:
        """Start recurring blackouts: drop traffic for `drop_sec` every `interval_sec`."""
        if drop_sec <= 0 or drop_sec > 3600:
            return {"ok": False, "message": "drop_sec must be between 0.1 and 3600", "state": self.get_status()}
        if interval_sec < 0 or interval_sec > 86400:
            return {"ok": False, "message": "interval_sec must be between 0 and 86400", "state": self.get_status()}
        if cycles < 0:
            return {"ok": False, "message": "cycles must be >= 0 (0 = infinite)", "state": self.get_status()}

        self.stop(silent=True)

        with self._lock:
            self._drop_sec = float(drop_sec)
            self._interval_sec = float(interval_sec)
            self._max_cycles = int(cycles)
            self._cycles_completed = 0
            self._running = True
            self._in_blackout = False
            self._stop_event.clear()

        mode_label = f"{cycles} cycle(s)" if cycles > 0 else "continuous"
        self._on_log(
            "INFO",
            f"Blackout simulator started: drop {drop_sec:g}s every {interval_sec:g}s ({mode_label})",
        )
        self._thread = threading.Thread(target=self._loop_worker, daemon=True)
        self._thread.start()
        return {"ok": True, "message": f"Blackout simulator started ({drop_sec:g}s drop / {interval_sec:g}s online)", "state": self.get_status()}

    def trigger_once(self, drop_sec: float = 5.0) -> dict[str, Any]:
        """Trigger a single immediate blackout for `drop_sec` seconds, then restore."""
        return self.start_loop(drop_sec=drop_sec, interval_sec=0.0, cycles=1)

    def _loop_worker(self) -> None:
        try:
            while not self._stop_event.is_set():
                # 1. Start blackout drop phase
                ok, err = self._enable_drop()
                if not ok:
                    self._on_log("ERROR", f"Blackout failed to engage nftables drop: {err}")
                    break

                with self._lock:
                    self._in_blackout = True
                    self._phase_ends_at = time.time() + self._drop_sec
                self._on_log("INFO", f"BLACKOUT ENGAGED — dropping all {self.cfg.ap_interface} traffic for {self._drop_sec:g}s")

                if self._stop_event.wait(self._drop_sec):
                    break

                # 2. Restore traffic
                self._disable_drop()
                with self._lock:
                    self._in_blackout = False
                    self._cycles_completed += 1
                    done = self._max_cycles > 0 and self._cycles_completed >= self._max_cycles
                    if not done:
                        self._phase_ends_at = time.time() + self._interval_sec
                self._on_log("SUCCESS", f"Blackout ended — traffic restored (cycle #{self._cycles_completed})")

                if done:
                    break

                if self._interval_sec > 0 and self._stop_event.wait(self._interval_sec):
                    break
        finally:
            self._disable_drop()
            with self._lock:
                self._running = False
                self._in_blackout = False
                self._phase_ends_at = None

    def stop(self, silent: bool = False) -> dict[str, Any]:
        """Stop blackout loop immediately and ensure traffic is restored."""
        self._stop_event.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=3)
        self._disable_drop()
        with self._lock:
            was_running = self._running or self._in_blackout
            self._running = False
            self._in_blackout = False
            self._phase_ends_at = None
        if not silent and was_running:
            self._on_log("SUCCESS", "Blackout simulator stopped — network traffic restored")
        return {"ok": True, "message": "Blackout simulator stopped", "state": self.get_status()}

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            remaining = 0.0
            if self._running and self._phase_ends_at is not None:
                remaining = max(0.0, round(self._phase_ends_at - time.time(), 1))
            return {
                "running": self._running,
                "in_blackout": self._in_blackout,
                "drop_sec": self._drop_sec,
                "interval_sec": self._interval_sec,
                "max_cycles": self._max_cycles,
                "cycles_completed": self._cycles_completed,
                "phase_remaining_sec": remaining,
            }

    def shutdown(self) -> None:
        self.stop(silent=True)
