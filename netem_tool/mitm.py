"""Optional transparent mitmproxy HTTPS inspection manager.

Starts mitmweb (or mitmdump) in transparent mode and redirects HTTP/HTTPS (80/443)
from the AP interface using an isolated `ip netem_mitm` nftables table so toggling
it off leaves the host's base NAT/firewall rules completely untouched.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .config import NetworkConfig


class MitmProxyManager:
    """Manages transparent mitmproxy process and isolated nftables redirect rules."""

    TABLE_NAME = "netem_mitm"

    def __init__(self, cfg: NetworkConfig, on_log: Callable[[str, str], None] | None = None) -> None:
        self.cfg = cfg
        self._on_log = on_log or (lambda _lvl, _msg: None)
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._running = False
        self._mode_bin: str | None = None
        self._flow_file: str | None = None
        self._started_at: float | None = None

    def _find_mitm_binary(self) -> str | None:
        for name in ("mitmweb", "mitmdump"):
            found = shutil.which(name)
            if found:
                return found
        return None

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

    def _install_redirect_rules(self) -> tuple[bool, str]:
        ap = self.cfg.ap_interface
        port = int(self.cfg.mitm_port)
        self._run_nft(["delete", "table", "ip", self.TABLE_NAME], ignore_errors=True)
        steps = [
            ["add", "table", "ip", self.TABLE_NAME],
            ["add", "chain", "ip", self.TABLE_NAME, "prerouting", "{ type nat hook prerouting priority -100; policy accept; }"],
            ["add", "rule", "ip", self.TABLE_NAME, "prerouting", "iifname", ap, "tcp", "dport", "{ 80, 443 }", "redirect", "to", f":{port}"],
        ]
        for step in steps:
            ok, out = self._run_nft(step)
            if not ok:
                self._run_nft(["delete", "table", "ip", self.TABLE_NAME], ignore_errors=True)
                return False, out
        return True, "Transparent redirect rules active"

    def _remove_redirect_rules(self) -> None:
        self._run_nft(["delete", "table", "ip", self.TABLE_NAME], ignore_errors=True)

    def get_cert_path(self) -> Path | None:
        """Locate the mitmproxy CA certificate (.pem) if generated."""
        candidates = [
            Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem",
            Path("/root/.mitmproxy/mitmproxy-ca-cert.pem"),
        ]
        if os.environ.get("SUDO_USER"):
            candidates.insert(0, Path(f"/home/{os.environ['SUDO_USER']}/.mitmproxy/mitmproxy-ca-cert.pem"))
        for path in candidates:
            try:
                if path.exists():
                    return path
            except OSError:
                continue
        return None

    def start(self, save_flows: bool = True) -> dict[str, Any]:
        """Start transparent mitmproxy and enable AP port 80/443 redirection."""
        with self._lock:
            if self._running:
                return {"ok": False, "message": "mitmproxy is already running", "state": self._state_unlocked()}

            sessions_dir = self.cfg.ensure_sessions_dir()
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            flow_path = str(sessions_dir / f"mitm_{ts}.mitm") if save_flows else None

            if self.cfg.dry_run:
                self._running = True
                self._mode_bin = "mitmweb (dry-run)"
                self._flow_file = flow_path
                self._started_at = time.time()
                self._on_log(
                    "SUCCESS",
                    f"mitmproxy started (dry-run) on :{self.cfg.mitm_port} (web UI :{self.cfg.mitm_web_port})",
                )
                return {"ok": True, "message": "mitmproxy started (dry-run)", "state": self._state_unlocked()}

            mitm_bin = self._find_mitm_binary()
            if not mitm_bin:
                msg = "mitmproxy is not installed. Install with: sudo apt install mitmproxy (or pip install mitmproxy)"
                self._on_log("ERROR", msg)
                return {"ok": False, "message": msg, "state": self._state_unlocked()}

            cmd = [
                mitm_bin,
                "--mode",
                "transparent",
                "--showhost",
                "--listen-host",
                "0.0.0.0",
                "--listen-port",
                str(self.cfg.mitm_port),
            ]
            if Path(mitm_bin).name == "mitmweb":
                cmd.extend(
                    [
                        "--web-host",
                        "0.0.0.0",
                        "--web-port",
                        str(self.cfg.mitm_web_port),
                        "--set",
                        "web_open_browser=false",
                    ]
                )
            if flow_path:
                cmd.extend(["-w", flow_path])

            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            except OSError as exc:
                msg = f"Failed to start {mitm_bin}: {exc}"
                self._on_log("ERROR", msg)
                return {"ok": False, "message": msg, "state": self._state_unlocked()}

            time.sleep(0.4)
            if proc.poll() is not None:
                err = proc.stderr.read().decode("utf-8", errors="replace").strip() if proc.stderr else str(proc.returncode)
                msg = f"mitmproxy exited immediately: {err}"
                self._on_log("ERROR", msg)
                return {"ok": False, "message": msg, "state": self._state_unlocked()}

            ok, err = self._install_redirect_rules()
            if not ok:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                msg = f"Failed to install nftables redirect for mitmproxy: {err}"
                self._on_log("ERROR", msg)
                return {"ok": False, "message": msg, "state": self._state_unlocked()}

            self._proc = proc
            self._running = True
            self._mode_bin = Path(mitm_bin).name
            self._flow_file = flow_path
            self._started_at = time.time()
            self._on_log(
                "SUCCESS",
                f"Transparent {self._mode_bin} active on :{self.cfg.mitm_port} (redirecting {self.cfg.ap_interface} TCP 80/443)",
            )
            return {"ok": True, "message": f"mitmproxy started ({self._mode_bin})", "state": self._state_unlocked()}

    def stop(self) -> dict[str, Any]:
        """Stop mitmproxy and remove nftables transparent redirect rules."""
        with self._lock:
            self._remove_redirect_rules()
            if self._proc is not None:
                try:
                    self._proc.send_signal(signal.SIGTERM)
                    self._proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=2)
                except OSError:
                    pass
                self._proc = None

            was_running = self._running
            self._running = False
            self._mode_bin = None
            self._started_at = None
            if was_running:
                self._on_log("SUCCESS", "mitmproxy stopped and port 80/443 redirect rules removed")
            return {"ok": True, "message": "mitmproxy stopped", "state": self._state_unlocked()}

    def _state_unlocked(self) -> dict[str, Any]:
        if self._running and self._proc is not None and self._proc.poll() is not None:
            self._running = False
            self._proc = None
            self._remove_redirect_rules()
        cert = self.get_cert_path()
        return {
            "running": self._running,
            "installed": self.cfg.dry_run or (self._find_mitm_binary() is not None),
            "binary": self._mode_bin,
            "listen_port": self.cfg.mitm_port,
            "web_port": self.cfg.mitm_web_port,
            "flow_file": self._flow_file,
            "cert_available": cert is not None,
            "cert_path": str(cert) if cert else None,
            "elapsed_sec": round(time.time() - self._started_at, 1) if (self._running and self._started_at) else 0.0,
        }

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return self._state_unlocked()

    def shutdown(self) -> None:
        self.stop()
