"""Packet capture management (tcpdump on ifb0 for ingress and AP interface for egress)."""

from __future__ import annotations

import os
import re
import shutil
import signal
import struct
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .config import NetworkConfig


def sanitize_label(label: str) -> str:
    """Restrict session label to safe filename characters."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", label.strip())
    return cleaned.strip("_")[:48]


@dataclass
class CaptureState:
    direction: str  # "ingress", "egress", or "combined"
    interface: str
    running: bool = False
    filepath: str | None = None
    started_at: float | None = None
    auto_stop_sec: int = 0
    auto_stop_mb: float = 0.0
    pid: int | None = None

    def to_dict(self) -> dict[str, Any]:
        size_bytes = 0
        if self.filepath and Path(self.filepath).exists():
            try:
                size_bytes = Path(self.filepath).stat().st_size
            except OSError:
                size_bytes = 0
        elapsed = round(time.time() - self.started_at, 1) if (self.running and self.started_at) else 0.0
        return {
            "direction": self.direction,
            "interface": self.interface,
            "running": self.running,
            "filepath": self.filepath,
            "filename": Path(self.filepath).name if self.filepath else None,
            "size_bytes": size_bytes,
            "elapsed_sec": elapsed,
            "auto_stop_sec": self.auto_stop_sec,
            "auto_stop_mb": self.auto_stop_mb,
            "pid": self.pid,
        }


def _write_demo_pcap(filepath: Path, direction: str) -> None:
    """Write a minimal valid PCAP with sample DNS/TCP/TLS packets for dry-run demos."""
    # Global PCAP header (little-endian, linktype 1 = Ethernet)
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    packets: list[bytes] = []
    now = int(time.time())

    def eth_ipv4_frame(src_ip: str, dst_ip: str, proto: int, payload: bytes) -> bytes:
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
        total_len = 20 + len(payload)
        src_b = bytes(int(x) for x in src_ip.split("."))
        dst_b = bytes(int(x) for x in dst_ip.split("."))
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, proto, 0, src_b, dst_b)
        return eth + ip_hdr + payload

    def udp_pkt(sport: int, dport: int, data: bytes) -> bytes:
        return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data

    def tcp_pkt(sport: int, dport: int, data: bytes) -> bytes:
        return struct.pack("!HHIIBBHHH", sport, dport, 1000, 1, 0x50, 0x18, 65535, 0, 0) + data

    def dns_query(domain: str) -> bytes:
        qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
        return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)

    src = "192.168.60.98" if direction == "egress" else "93.184.216.34"
    dst = "93.184.216.34" if direction == "egress" else "192.168.60.98"

    # Sample DNS + bidirectional HTTPS traffic
    sample_frames = [
        eth_ipv4_frame("192.168.60.98", "8.8.8.8", 17, udp_pkt(51234, 53, dns_query("example.com"))),
        eth_ipv4_frame("192.168.60.98", "8.8.8.8", 17, udp_pkt(51235, 53, dns_query("api.github.com"))),
        eth_ipv4_frame(src, dst, 6, tcp_pkt(54321, 443, b"\x16\x03\x01\x00\x20" + b"A" * 32)),
        eth_ipv4_frame(dst, src, 6, tcp_pkt(443, 54321, b"B" * 512)),
    ]
    if direction == "combined":
        sample_frames.append(eth_ipv4_frame("192.168.60.98", "1.1.1.1", 17, udp_pkt(54322, 443, b"QUIC" + b"C" * 96)))
        sample_frames.append(eth_ipv4_frame("1.1.1.1", "192.168.60.98", 17, udp_pkt(443, 54322, b"QUIC" + b"D" * 256)))

    with filepath.open("wb") as fh:
        fh.write(global_hdr)
        for idx, frame in enumerate(sample_frames):
            pkt_hdr = struct.pack("<IIII", now + idx, idx * 1000, len(frame), len(frame))
            fh.write(pkt_hdr + frame)


class CaptureManager:
    """Manages simultaneous Ingress (download) and Egress (upload) tcpdump processes."""

    def __init__(self, cfg: NetworkConfig, on_log: Callable[[str, str], None] | None = None) -> None:
        self.cfg = cfg
        self._on_log = on_log or (lambda _lvl, _msg: None)
        self._lock = threading.Lock()
        self._procs: dict[str, subprocess.Popen[bytes] | None] = {"ingress": None, "egress": None, "combined": None}
        self._states: dict[str, CaptureState] = {
            "ingress": CaptureState(direction="ingress", interface=cfg.ifb_interface),
            "egress": CaptureState(direction="egress", interface=cfg.ap_interface),
            "combined": CaptureState(direction="combined", interface=cfg.ap_interface),
        }
        self._stop_event = threading.Event()
        self._watchdog = threading.Thread(target=self._watchdog_loop, daemon=True)
        self._watchdog.start()

    def _iface_for(self, direction: str) -> str:
        if direction == "ingress":
            return self.cfg.ifb_interface
        if direction in ("egress", "combined"):
            return self.cfg.ap_interface
        raise ValueError(f"Unknown capture direction: {direction}")

    def _tcpdump_cmd(self, direction: str, interface: str, filepath: Path) -> list[str]:
        tcpdump_bin = shutil.which("tcpdump") or "/usr/bin/tcpdump"
        base = [tcpdump_bin] if os.geteuid() == 0 else ["sudo", "-n", tcpdump_bin]
        # -U packet-buffered so files grow immediately and flush cleanly
        # For combined bidirectional capture on AP iface, capture both directions (no -Q restriction)
        extra = ["-Q", "in"] if direction == "egress" else []
        return [*base, "-i", interface, *extra, "-U", "-w", str(filepath)]

    def start_capture(
        self,
        direction: str,
        label: str = "",
        auto_stop_sec: int = 0,
        auto_stop_mb: float = 0.0,
    ) -> dict[str, Any]:
        """Start ingress, egress, or both captures."""
        if direction == "both":
            r1 = self.start_capture("ingress", label=label, auto_stop_sec=auto_stop_sec, auto_stop_mb=auto_stop_mb)
            r2 = self.start_capture("egress", label=label, auto_stop_sec=auto_stop_sec, auto_stop_mb=auto_stop_mb)
            return {
                "ok": r1["ok"] and r2["ok"],
                "ingress": r1,
                "egress": r2,
            }

        iface = self._iface_for(direction)
        sessions_dir = self.cfg.ensure_sessions_dir()
        safe_label = sanitize_label(label)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        suffix = f"_{safe_label}" if safe_label else ""
        filepath = sessions_dir / f"{direction}_{ts}{suffix}.pcap"

        with self._lock:
            state = self._states[direction]
            if state.running:
                return {"ok": False, "message": f"{direction.capitalize()} capture is already running", "state": state.to_dict()}

            state.interface = iface
            state.filepath = str(filepath)
            state.auto_stop_sec = max(0, int(auto_stop_sec))
            state.auto_stop_mb = max(0.0, float(auto_stop_mb))
            state.started_at = time.time()

            if self.cfg.dry_run:
                _write_demo_pcap(filepath, direction)
                state.running = True
                state.pid = None
                self._on_log("SUCCESS", f"{direction.capitalize()} capture started (dry-run): {filepath}")
                return {"ok": True, "message": f"{direction.capitalize()} capture started", "state": state.to_dict()}

            if not os.path.exists(f"/sys/class/net/{iface}"):
                state.filepath = None
                state.started_at = None
                msg = f"Capture interface '{iface}' does not exist"
                self._on_log("ERROR", msg)
                return {"ok": False, "message": msg, "state": state.to_dict()}

            cmd = self._tcpdump_cmd(direction, iface, filepath)
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
            except OSError as exc:
                state.filepath = None
                state.started_at = None
                msg = f"Failed to start tcpdump: {exc}"
                self._on_log("ERROR", msg)
                return {"ok": False, "message": msg, "state": state.to_dict()}

            # Brief check to detect immediate failure (e.g. sudo or permission error)
            time.sleep(0.2)
            if proc.poll() is not None:
                err_txt = ""
                if proc.stderr:
                    err_txt = proc.stderr.read().decode("utf-8", errors="replace").strip()
                state.filepath = None
                state.started_at = None
                msg = f"tcpdump exited immediately: {err_txt or proc.returncode}"
                self._on_log("ERROR", msg)
                return {"ok": False, "message": msg, "state": state.to_dict()}

            self._procs[direction] = proc
            state.running = True
            state.pid = proc.pid
            self._on_log("SUCCESS", f"{direction.capitalize()} capture started: {filepath}")
            return {"ok": True, "message": f"{direction.capitalize()} capture started", "state": state.to_dict()}

    def stop_capture(self, direction: str, reason: str = "") -> dict[str, Any]:
        """Stop ingress, egress, or both captures cleanly."""
        if direction == "all":
            return {
                "ok": True,
                "ingress": self.stop_capture("ingress", reason=reason),
                "egress": self.stop_capture("egress", reason=reason),
                "combined": self.stop_capture("combined", reason=reason),
            }
        if direction == "both":
            r1 = self.stop_capture("ingress", reason=reason)
            r2 = self.stop_capture("egress", reason=reason)
            return {"ok": True, "ingress": r1, "egress": r2}

        with self._lock:
            state = self._states[direction]
            proc = self._procs[direction]
            if not state.running:
                return {"ok": True, "message": f"{direction.capitalize()} capture is not running", "state": state.to_dict()}

            if proc is not None:
                try:
                    proc.send_signal(signal.SIGTERM)
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                except OSError:
                    pass
                self._procs[direction] = None

            state.running = False
            state.pid = None
            suffix = f" ({reason})" if reason else ""
            self._on_log("SUCCESS", f"{direction.capitalize()} capture stopped{suffix}")
            return {"ok": True, "message": f"{direction.capitalize()} capture stopped{suffix}", "state": state.to_dict()}

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            # Reconcile if a subprocess exited unexpectedly
            for direction in ("ingress", "egress", "combined"):
                proc = self._procs[direction]
                state = self._states[direction]
                if state.running and proc is not None and proc.poll() is not None:
                    state.running = False
                    state.pid = None
                    self._procs[direction] = None
                    self._on_log("INFO", f"{direction.capitalize()} capture process exited")
            return {
                "ingress": self._states["ingress"].to_dict(),
                "egress": self._states["egress"].to_dict(),
                "combined": self._states["combined"].to_dict(),
            }

    def _watchdog_loop(self) -> None:
        while not self._stop_event.wait(0.5):
            to_stop: list[tuple[str, str]] = []
            with self._lock:
                for direction, state in self._states.items():
                    if not state.running:
                        continue
                    if state.auto_stop_sec > 0 and state.started_at:
                        if (time.time() - state.started_at) >= state.auto_stop_sec:
                            to_stop.append((direction, f"auto-stop reached {state.auto_stop_sec}s"))
                            continue
                    if state.auto_stop_mb > 0 and state.filepath and Path(state.filepath).exists():
                        try:
                            size_mb = Path(state.filepath).stat().st_size / (1024 * 1024)
                            if size_mb >= state.auto_stop_mb:
                                to_stop.append((direction, f"auto-stop reached {state.auto_stop_mb:g} MB"))
                        except OSError:
                            pass
            for direction, reason in to_stop:
                self.stop_capture(direction, reason=reason)

    def shutdown(self) -> None:
        self._stop_event.set()
        self.stop_capture("all", reason="shutdown")
