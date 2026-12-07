"""FastAPI Web UI & REST API for the Linux Network Emulator."""

from __future__ import annotations

import argparse
import threading
import uuid
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .blackout import BlackoutSimulator
from .capture import CaptureManager
from .config import PROJECT_ROOT, NetworkConfig, load_config
from .md_to_pdf import markdown_to_pdf
from .mitm import MitmProxyManager
from .monitor import NetworkMonitor
from .pcap_summary import analyze_pcap_to_markdown, format_bytes
from .traffic_control import ThrottleSettings, TrafficController

STATIC_DIR = PROJECT_ROOT / "static"


class ThrottleRequest(BaseModel):
    download_mbps: float = Field(0.0, ge=0.0, le=10000.0)
    upload_mbps: float = Field(0.0, ge=0.0, le=10000.0)
    delay_ms: float = Field(0.0, ge=0.0, le=30000.0)
    jitter_ms: float = Field(0.0, ge=0.0, le=10000.0)
    loss_pct: float = Field(0.0, ge=0.0, le=100.0)
    reorder_pct: float = Field(0.0, ge=0.0, le=100.0)
    duplicate_pct: float = Field(0.0, ge=0.0, le=100.0)
    corrupt_pct: float = Field(0.0, ge=0.0, le=100.0)


class CaptureStartRequest(BaseModel):
    direction: str = Field(..., pattern="^(ingress|egress|combined|both)$")
    label: str = ""
    auto_stop_sec: int = Field(0, ge=0, le=86400)
    auto_stop_mb: float = Field(0.0, ge=0.0, le=100000.0)


class CaptureStopRequest(BaseModel):
    direction: str = Field(..., pattern="^(ingress|egress|combined|both|all)$")


class BlackoutStartRequest(BaseModel):
    drop_sec: float = Field(5.0, gt=0.0, le=3600.0)
    interval_sec: float = Field(30.0, ge=0.0, le=86400.0)
    cycles: int = Field(0, ge=0, le=100000)


class BlackoutOnceRequest(BaseModel):
    drop_sec: float = Field(5.0, gt=0.0, le=3600.0)


class MitmStartRequest(BaseModel):
    save_flows: bool = True


class SummarizeRequest(BaseModel):
    filename: str


class AppState:
    """Shared runtime state for the web server."""

    def __init__(self, cfg: NetworkConfig) -> None:
        self.cfg = cfg
        self.cfg.ensure_sessions_dir()
        self.logs: deque[dict[str, str]] = deque(maxlen=500)
        self._log_lock = threading.Lock()
        self.tc = TrafficController(cfg)
        self.monitor = NetworkMonitor(cfg)
        self.capture = CaptureManager(cfg, on_log=self.add_log)
        self.blackout = BlackoutSimulator(cfg, on_log=self.add_log)
        self.mitm = MitmProxyManager(cfg, on_log=self.add_log)
        self.jobs: dict[str, dict[str, Any]] = {}
        self._jobs_lock = threading.Lock()

        if self.tc.ifb_exists():
            self.add_log("SUCCESS", f"{cfg.ifb_interface} interface detected")
        else:
            self.add_log(
                "INFO",
                f"{cfg.ifb_interface} not detected yet (run setup.sh or 'ap-boot' on the target Linux host)",
            )
        if cfg.dry_run:
            self.add_log("INFO", "Running in DRY-RUN mode — tc and tcpdump calls are simulated")

    def add_log(self, level: str, message: str) -> None:
        entry = {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "level": level.upper(),
            "message": message,
        }
        with self._log_lock:
            self.logs.append(entry)

    def get_logs(self) -> list[dict[str, str]]:
        with self._log_lock:
            return list(self.logs)

    def clear_logs(self) -> None:
        with self._log_lock:
            self.logs.clear()

    def safe_session_file(self, filename: str) -> Path:
        """Resolve a filename strictly inside sessions_dir to prevent path traversal."""
        if not filename or Path(filename).name != filename or "/" in filename or "\\" in filename:
            raise HTTPException(status_code=400, detail="Invalid filename")
        sessions_root = Path(self.cfg.sessions_dir).resolve()
        candidate = (sessions_root / filename).resolve()
        if candidate.parent != sessions_root:
            raise HTTPException(status_code=400, detail="Invalid file path")
        if not candidate.exists():
            raise HTTPException(status_code=404, detail="File not found")
        return candidate


REFERENCE_SECTIONS = [
    {
        "title": "BANDWIDTH (Download / Upload)",
        "summary": (
            "Controls maximum throughput in Mbps. Download shaping runs on the IFB mirror interface "
            "(HTB), while upload shaping caps outbound WAN traffic (TBF). Low bandwidth causes buffering, "
            "slow asset loading, and stalls."
        ),
        "levels": [
            ("good", "Good: 10+ Mbps — smooth web, streaming, and interactive app performance."),
            ("warn", "Noticeable: 3–10 Mbps — slower media loads and adaptive bitrate downscaling."),
            ("bad", "Constrained: < 3 Mbps — noticeable buffering, timeouts, and degraded responsiveness."),
        ],
    },
    {
        "title": "LATENCY (Delay)",
        "summary": (
            "One-way delay added to packets in milliseconds. High latency increases round-trip time (RTT), "
            "making API calls, real-time audio/video, and interactive UIs feel sluggish."
        ),
        "levels": [
            ("good", "Excellent: < 30 ms — snappy, local-LAN-like responsiveness."),
            ("warn", "Noticeable: 50–150 ms — mild lag on interactive requests and voice calls."),
            ("bad", "High: 200+ ms — severe lag, visible stalls, and TCP throughput degradation."),
        ],
    },
    {
        "title": "JITTER (Delay Variation)",
        "summary": (
            "Random variation around the base delay (ms, normal distribution). High jitter causes uneven "
            "packet arrival times, breaking real-time voice/video buffers and causing choppy playback."
        ),
        "levels": [
            ("good", "Acceptable: < 10 ms — smooth, consistent delivery."),
            ("warn", "Noticeable: 10–30 ms — occasional audio/video hiccups and buffer adjustments."),
            ("bad", "Severe: 40+ ms — choppy streams, rubber-banding, and unstable real-time sessions."),
        ],
    },
    {
        "title": "PACKET LOSS",
        "summary": (
            "Percentage of packets dropped outright. TCP retransmits lost packets (cutting throughput sharply), "
            "while UDP streams lose frames or audio chunks immediately."
        ),
        "levels": [
            ("good", "Acceptable: 0–0.5% — rare glitches, mostly invisible to users."),
            ("warn", "Noticeable: 1–3% — stuttering, retransmissions, slower page/API responses."),
            ("bad", "Severe: 5%+ — frequent disconnects, broken media streams, and failed requests."),
        ],
    },
    {
        "title": "REORDERING",
        "summary": (
            "Delivers a percentage of packets out of sequence (requires a non-zero delay; defaults to 1 ms "
            "automatically if delay is 0). Tests how resilient protocols and apps are to out-of-order delivery."
        ),
        "levels": [
            ("good", "Acceptable: 0% — packets arrive strictly in order."),
            ("warn", "Noticeable: 1–3% — minor jitter and spurious TCP fast-retransmits."),
            ("bad", "Severe: 5%+ — degraded streaming quality and erratic real-time state updates."),
        ],
    },
    {
        "title": "DUPLICATION",
        "summary": (
            "Delivers copies of packets twice. Useful for verifying idempotency, sequence-number handling, "
            "and whether duplicate UDP packets confuse application state."
        ),
        "levels": [
            ("good", "Acceptable: 0% — no duplicate packets."),
            ("warn", "Noticeable: 1–2% — minor bandwidth waste; well-written protocols discard silently."),
            ("bad", "Severe: 5%+ — elevated CPU/bandwidth overhead and potential app errors."),
        ],
    },
    {
        "title": "CORRUPTION",
        "summary": (
            "Introduces random single-bit errors into packet payloads. Causes L3/L4 checksum failures and "
            "silent drops at the receiver, mimicking noisy wireless links or failing hardware."
        ),
        "levels": [
            ("good", "Acceptable: 0% — clean links."),
            ("warn", "Noticeable: 0.5–1% — triggers retransmissions similar to packet loss."),
            ("bad", "Severe: 2%+ — heavy packet rejection and unstable connections."),
        ],
    },
]


def create_app(cfg: NetworkConfig | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    runtime_cfg = cfg or load_config()
    state = AppState(runtime_cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        state.blackout.shutdown()
        state.mitm.shutdown()
        state.capture.shutdown()

    app = FastAPI(title="ChokePoint — Network Emulator & Packet Capture", version="1.0.0", lifespan=lifespan)
    app.state.netem = state

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            return HTMLResponse("<h1>ChokePoint</h1><p>Missing static/index.html</p>", status_code=500)
        return HTMLResponse(index_file.read_text(encoding="utf-8"))

    @app.get("/api/status")
    def get_status() -> dict[str, Any]:
        return {
            "config": {
                "wan_interface": state.cfg.wan_interface,
                "ap_interface": state.cfg.ap_interface,
                "ifb_interface": state.cfg.ifb_interface,
                "ap_ssid": state.cfg.ap_ssid,
                "ap_ip": state.cfg.ap_ip,
                "ap_subnet": state.cfg.ap_subnet,
                "dry_run": state.cfg.dry_run,
                "presets": state.cfg.presets,
            },
            "services": state.monitor.get_service_statuses(),
            "bandwidth": state.monitor.get_bandwidth_rates(),
            "throttle": state.tc.current_settings.to_dict(),
            "tc_rules": state.tc.get_tc_rules(),
            "blackout": state.blackout.get_status(),
            "capture": state.capture.get_status(),
            "mitm": state.mitm.get_status(),
            "logs": state.get_logs(),
        }

    @app.get("/api/devices")
    def get_devices() -> dict[str, Any]:
        devices = state.monitor.get_connected_devices()
        return {"count": len(devices), "devices": devices}

    @app.get("/api/tc-rules")
    def get_tc_rules() -> dict[str, Any]:
        rules = state.tc.get_tc_rules()
        state.add_log("INFO", f"Refreshed TC rules ({state.cfg.ifb_interface} & {state.cfg.wan_interface})")
        return rules

    @app.post("/api/throttle/apply")
    def apply_throttle(req: ThrottleRequest) -> dict[str, Any]:
        settings = ThrottleSettings(**req.model_dump())
        state.add_log("INFO", f"Applying settings: {settings.summary_str()}")
        res = state.tc.apply_settings(settings)
        state.add_log("SUCCESS" if res["ok"] else "ERROR", res["message"])
        return res

    @app.post("/api/throttle/reset")
    def reset_throttle() -> dict[str, Any]:
        state.add_log("INFO", "Clearing all network settings...")
        res = state.tc.clear_shaping()
        state.add_log("SUCCESS" if res["ok"] else "ERROR", res["message"])
        return res

    @app.post("/api/throttle/preset/{name}")
    def apply_preset(name: str) -> dict[str, Any]:
        key = name.lower()
        if key == "clear":
            return reset_throttle()
        preset = state.cfg.presets.get(key)
        if not preset:
            raise HTTPException(status_code=404, detail=f"Unknown preset: {name}")
        settings = ThrottleSettings(**preset)
        state.add_log("INFO", f"Applying preset '{key}': {settings.summary_str()}")
        res = state.tc.apply_settings(settings)
        state.add_log("SUCCESS" if res["ok"] else "ERROR", res["message"])
        return res

    @app.post("/api/capture/start")
    def start_capture(req: CaptureStartRequest) -> dict[str, Any]:
        return state.capture.start_capture(
            direction=req.direction,
            label=req.label,
            auto_stop_sec=req.auto_stop_sec,
            auto_stop_mb=req.auto_stop_mb,
        )

    @app.post("/api/capture/stop")
    def stop_capture(req: CaptureStopRequest) -> dict[str, Any]:
        return state.capture.stop_capture(direction=req.direction)

    # --- Blackout Simulator ---
    @app.post("/api/blackout/start")
    def start_blackout(req: BlackoutStartRequest) -> dict[str, Any]:
        return state.blackout.start_loop(drop_sec=req.drop_sec, interval_sec=req.interval_sec, cycles=req.cycles)

    @app.post("/api/blackout/once")
    def trigger_blackout_once(req: BlackoutOnceRequest) -> dict[str, Any]:
        return state.blackout.trigger_once(drop_sec=req.drop_sec)

    @app.post("/api/blackout/stop")
    def stop_blackout() -> dict[str, Any]:
        return state.blackout.stop()

    # --- Transparent mitmproxy HTTPS Inspection ---
    @app.post("/api/mitm/start")
    def start_mitm(req: MitmStartRequest) -> dict[str, Any]:
        return state.mitm.start(save_flows=req.save_flows)

    @app.post("/api/mitm/stop")
    def stop_mitm() -> dict[str, Any]:
        return state.mitm.stop()

    @app.get("/api/mitm/cert")
    def download_mitm_cert() -> FileResponse:
        cert = state.mitm.get_cert_path()
        if not cert:
            raise HTTPException(
                status_code=404,
                detail="mitmproxy CA certificate not found yet. Enable mitmproxy once to generate ~/.mitmproxy/mitmproxy-ca-cert.pem.",
            )
        return FileResponse(str(cert), filename="mitmproxy-ca-cert.pem", media_type="application/x-pem-file")

    @app.get("/api/mitm/guide")
    def get_mitm_guide() -> dict[str, str]:
        guide_path = PROJECT_ROOT / "MITMPROXY_GUIDE.md"
        if not guide_path.exists():
            raise HTTPException(status_code=404, detail="MITMPROXY_GUIDE.md not found")
        return {"filename": "MITMPROXY_GUIDE.md", "content": guide_path.read_text(encoding="utf-8", errors="replace")}

    @app.get("/api/pcaps")
    def list_pcaps() -> dict[str, Any]:
        sessions_dir = state.cfg.ensure_sessions_dir()
        files: list[dict[str, Any]] = []
        for p in sorted(
            [*sessions_dir.glob("*.pcap"), *sessions_dir.glob("*.pcapng")],
            key=lambda x: x.stat().st_mtime,
            reverse=True,
        ):
            st = p.stat()
            files.append(
                {
                    "filename": p.name,
                    "size_bytes": st.st_size,
                    "size_human": format_bytes(st.st_size),
                    "captured": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                }
            )
        return {"count": len(files), "files": files}

    @app.get("/api/pcaps/{filename}/download")
    def download_pcap(filename: str) -> FileResponse:
        path = state.safe_session_file(filename)
        if path.suffix.lower() not in {".pcap", ".pcapng"}:
            raise HTTPException(status_code=400, detail="Not a PCAP file")
        return FileResponse(str(path), filename=path.name, media_type="application/vnd.tcpdump.pcap")

    @app.post("/api/pcaps/summarize")
    def start_summarize(req: SummarizeRequest) -> dict[str, Any]:
        pcap_path = state.safe_session_file(req.filename)
        if pcap_path.suffix.lower() not in {".pcap", ".pcapng"}:
            raise HTTPException(status_code=400, detail="Selected file is not a .pcap/.pcapng file")

        job_id = uuid.uuid4().hex[:12]
        job: dict[str, Any] = {
            "job_id": job_id,
            "filename": pcap_path.name,
            "status": "running",
            "lines": [],
            "output_file": None,
            "error": None,
        }
        with state._jobs_lock:
            state.jobs[job_id] = job

        def _worker() -> None:
            def _progress(msg: str) -> None:
                with state._jobs_lock:
                    job["lines"].append(msg)

            try:
                out_md = analyze_pcap_to_markdown(
                    pcap_path,
                    ap_iface=state.cfg.ap_interface,
                    ifb_iface=state.cfg.ifb_interface,
                    progress=_progress,
                )
                with state._jobs_lock:
                    job["status"] = "done"
                    job["output_file"] = out_md.name
                state.add_log("SUCCESS", f"Generated summary: {out_md.name}")
            except Exception as exc:
                with state._jobs_lock:
                    job["status"] = "error"
                    job["error"] = str(exc)
                    job["lines"].append(f"ERROR: {exc}")
                state.add_log("ERROR", f"PCAP summary failed: {exc}")

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True, "job_id": job_id}

    @app.get("/api/jobs/{job_id}")
    def get_job(job_id: str) -> dict[str, Any]:
        with state._jobs_lock:
            job = state.jobs.get(job_id)
            if not job:
                raise HTTPException(status_code=404, detail="Job not found")
            return {
                "job_id": job["job_id"],
                "filename": job["filename"],
                "status": job["status"],
                "lines": list(job["lines"]),
                "output_file": job["output_file"],
                "error": job["error"],
            }

    @app.get("/api/reports")
    def list_reports() -> dict[str, Any]:
        sessions_dir = state.cfg.ensure_sessions_dir()
        reports: list[dict[str, Any]] = []
        for p in sorted(sessions_dir.glob("*.md"), key=lambda x: x.stat().st_mtime, reverse=True):
            st = p.stat()
            pdf_sibling = p.with_suffix(".pdf")
            reports.append(
                {
                    "filename": p.name,
                    "size_human": format_bytes(st.st_size),
                    "generated": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                    "has_pdf": pdf_sibling.exists(),
                    "pdf_filename": pdf_sibling.name if pdf_sibling.exists() else None,
                }
            )
        return {"count": len(reports), "reports": reports}

    @app.get("/api/reports/{filename}")
    def get_report(filename: str) -> dict[str, Any]:
        path = state.safe_session_file(filename)
        if path.suffix.lower() != ".md":
            raise HTTPException(status_code=400, detail="Only .md reports can be viewed")
        pdf_sibling = path.with_suffix(".pdf")
        return {
            "filename": path.name,
            "content": path.read_text(encoding="utf-8", errors="replace"),
            "has_pdf": pdf_sibling.exists(),
            "pdf_filename": pdf_sibling.name if pdf_sibling.exists() else None,
        }

    @app.get("/api/reports/{filename}/download")
    def download_report(filename: str) -> FileResponse:
        path = state.safe_session_file(filename)
        if path.suffix.lower() == ".pdf":
            media = "application/pdf"
        elif path.suffix.lower() == ".md":
            media = "text/markdown"
        else:
            raise HTTPException(status_code=400, detail="Unsupported report type")
        return FileResponse(str(path), filename=path.name, media_type=media)

    @app.post("/api/reports/{filename}/pdf")
    def export_report_pdf(filename: str) -> dict[str, Any]:
        md_path = state.safe_session_file(filename)
        if md_path.suffix.lower() != ".md":
            raise HTTPException(status_code=400, detail="Only .md files can be exported to PDF")
        try:
            pdf_path = markdown_to_pdf(md_path)
            state.add_log("SUCCESS", f"Exported PDF: {pdf_path.name}")
            return {
                "ok": True,
                "pdf_filename": pdf_path.name,
                "download_url": f"/api/reports/{pdf_path.name}/download",
            }
        except Exception as exc:
            state.add_log("ERROR", f"PDF export failed: {exc}")
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.post("/api/logs/clear")
    def clear_logs() -> dict[str, bool]:
        state.clear_logs()
        return {"ok": True}

    @app.get("/api/reference")
    def get_reference() -> dict[str, Any]:
        return {"sections": REFERENCE_SECTIONS}

    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the Linux Network Emulator Web UI.")
    parser.add_argument("--host", help="Bind host (default from config.json)")
    parser.add_argument("--port", type=int, help="Bind port (default from config.json)")
    parser.add_argument("--dry-run", action="store_true", help="Simulate tc and tcpdump without root/interfaces")
    args = parser.parse_args(argv)

    cfg = load_config()
    if args.host:
        cfg.web_host = args.host
    if args.port:
        cfg.web_port = args.port
    if args.dry_run:
        cfg.dry_run = True

    app = create_app(cfg)
    uvicorn.run(app, host=cfg.web_host, port=cfg.web_port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
