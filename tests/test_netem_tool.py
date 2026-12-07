"""End-to-end tests for traffic control, PCAP analysis, PDF export, and FastAPI Web UI."""

from __future__ import annotations

import struct
import time
from pathlib import Path

from fastapi.testclient import TestClient

from netem_tool.config import NetworkConfig
from netem_tool.md_to_pdf import markdown_to_pdf
from netem_tool.pcap_summary import analyze_pcap_to_markdown
from netem_tool.traffic_control import ThrottleSettings, TrafficController
from netem_tool.web_app import create_app


def _build_tls_client_hello(hostname: str) -> bytes:
    host_b = hostname.encode("ascii")
    # SNI extension: type(0x0000), len, list_len, name_type(0), name_len, name
    sni_entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    # ClientHello body: ver(2) + random(32) + sid_len(1) + cs_len(2)+cs(2) + comp_len(1)+comp(1) + ext_len(2)+ext
    ch_body = b"\x03\x03" + (b"\x01" * 32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _build_synthetic_pcap(path: Path) -> None:
    """Create a realistic synthetic Ethernet/IPv4 PCAP containing DNS, TLS SNI, HTTP, and UDP traffic."""
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

    def eth_ip(src: str, dst: str, proto: int, l4: bytes) -> bytes:
        eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
        ip = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(l4),
            1,
            0,
            64,
            proto,
            0,
            bytes(int(x) for x in src.split(".")),
            bytes(int(x) for x in dst.split(".")),
        )
        return eth + ip + l4

    def udp(sport: int, dport: int, payload: bytes) -> bytes:
        return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

    def tcp(sport: int, dport: int, payload: bytes) -> bytes:
        return struct.pack("!HHIIBBHHH", sport, dport, 100, 1, 0x50, 0x18, 65535, 0, 0) + payload

    def dns_q(domain: str) -> bytes:
        qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
        return struct.pack("!HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)

    long_domain = "a" * 30 + "." + "b" * 30 + ".example.org"
    frames = [
        eth_ip("192.168.60.98", "8.8.8.8", 17, udp(51000, 53, dns_q("api.example.com"))),
        eth_ip("192.168.60.98", "8.8.8.8", 17, udp(51001, 53, dns_q(long_domain))),
        eth_ip("192.168.60.98", "93.184.216.34", 6, tcp(52000, 443, _build_tls_client_hello("api.example.com"))),
        eth_ip("93.184.216.34", "192.168.60.98", 6, tcp(443, 52000, b"\x17\x03\x03\x00\x40" + b"X" * 64)),
        eth_ip("192.168.60.98", "93.184.216.34", 6, tcp(52001, 80, b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n")),
        eth_ip("192.168.60.98", "1.1.1.1", 17, udp(53000, 443, b"QUIC" + b"Y" * 120)),
    ]

    t0 = 1777400000
    with path.open("wb") as fh:
        fh.write(global_hdr)
        for idx, frame in enumerate(frames):
            fh.write(struct.pack("<IIII", t0 + idx, idx * 50000, len(frame), len(frame)))
            fh.write(frame)


def test_traffic_control_dry_run(tmp_path: Path) -> None:
    cfg = NetworkConfig(sessions_dir=str(tmp_path), dry_run=True)
    tc = TrafficController(cfg)

    res = tc.apply_settings(
        ThrottleSettings(
            download_mbps=5.0,
            upload_mbps=2.5,
            delay_ms=100.0,
            jitter_ms=25.0,
            loss_pct=3.0,
            reorder_pct=1.0,
            duplicate_pct=0.5,
            corrupt_pct=0.2,
        )
    )
    assert res["ok"] is True
    assert any("htb" in cmd for cmd in res["commands"])
    assert any("netem" in cmd and "delay 100ms 25ms" in cmd for cmd in res["commands"])
    assert any("tbf" in cmd and "2.5mbit" in cmd for cmd in res["commands"])

    cleared = tc.clear_shaping()
    assert cleared["ok"] is True
    assert tc.current_settings.is_empty()


def test_pcap_summary_and_pdf_export(tmp_path: Path) -> None:
    pcap_file = tmp_path / "egress_20260428_212347_TEST.pcap"
    _build_synthetic_pcap(pcap_file)

    progress_lines: list[str] = []
    md_path = analyze_pcap_to_markdown(pcap_file, progress=progress_lines.append)

    assert md_path.exists()
    assert md_path.name.startswith("egress_TEST_networksummary_")
    md_text = md_path.read_text(encoding="utf-8")

    # Core report sections present & generic (no company-specific sections)
    assert "# Network Traffic Analysis — Egress (Upload)" in md_text
    assert "## Traffic Overview" in md_text
    assert "## Security Flags" in md_text
    assert "## Protocol Distribution" in md_text
    assert "## Top 15 Conversations (by volume)" in md_text
    assert "## Top External IPs (by volume)" in md_text
    assert "## DNS Queries" in md_text
    assert "## TLS / QUIC Hostnames (SNI)" in md_text
    assert "## Port Usage" in md_text
    assert "## Full Protocol Hierarchy" in md_text
    assert "## Capture File Details" in md_text

    # Extracted artifacts from synthetic PCAP
    assert "api.example.com" in md_text
    assert "93.184.216.34" in md_text
    assert "Unencrypted HTTP traffic detected" in md_text
    assert "Possible DNS tunneling" in md_text
    assert "SHA-256" in md_text
    assert len(progress_lines) >= 10

    # PDF conversion
    pdf_path = markdown_to_pdf(md_path)
    assert pdf_path.exists()
    pdf_bytes = pdf_path.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 2000


def test_web_api_end_to_end(tmp_path: Path) -> None:
    cfg = NetworkConfig(sessions_dir=str(tmp_path), dry_run=True)
    app = create_app(cfg)

    with TestClient(app) as client:
        # Index HTML
        r = client.get("/")
        assert r.status_code == 200
        assert "ChokePoint" in r.text

        # Status & devices & reference
        st = client.get("/api/status").json()
        assert st["config"]["dry_run"] is True
        assert client.get("/api/devices").json()["count"] == 1
        assert len(client.get("/api/reference").json()["sections"]) == 7

        # Apply preset & custom throttle & reset
        p = client.post("/api/throttle/preset/bad").json()
        assert p["ok"] is True
        assert p["settings"]["delay_ms"] == 250.0

        a = client.post(
            "/api/throttle/apply",
            json={"download_mbps": 5, "upload_mbps": 5, "delay_ms": 100, "jitter_ms": 50, "loss_pct": 5},
        ).json()
        assert a["ok"] is True

        rst = client.post("/api/throttle/reset").json()
        assert rst["ok"] is True
        assert rst["settings"]["download_mbps"] == 0.0

        # Capture start/stop both (dry-run creates valid demo PCAPs)
        cap_start = client.post(
            "/api/capture/start",
            json={"direction": "both", "label": "DEMO", "auto_stop_sec": 0, "auto_stop_mb": 0},
        ).json()
        assert cap_start["ok"] is True

        cap_stop = client.post("/api/capture/stop", json={"direction": "both"}).json()
        assert cap_stop["ok"] is True

        # List PCAPs -> summarize -> poll -> open -> export PDF
        pcaps = client.get("/api/pcaps").json()["files"]
        assert len(pcaps) == 2
        target_pcap = pcaps[0]["filename"]

        job_id = client.post("/api/pcaps/summarize", json={"filename": target_pcap}).json()["job_id"]
        job = {}
        for _ in range(40):
            job = client.get(f"/api/jobs/{job_id}").json()
            if job["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        assert job["status"] == "done", job
        md_name = job["output_file"]

        reports = client.get("/api/reports").json()["reports"]
        assert any(rep["filename"] == md_name for rep in reports)

        rep_body = client.get(f"/api/reports/{md_name}").json()
        assert "## Traffic Overview" in rep_body["content"]

        pdf_res = client.post(f"/api/reports/{md_name}/pdf").json()
        assert pdf_res["ok"] is True
        dl = client.get(pdf_res["download_url"])
        assert dl.status_code == 200
        assert dl.content.startswith(b"%PDF-")

        # Path traversal rejected
        bad = client.get("/api/reports/..%2Fconfig.json")
        assert bad.status_code in (400, 404)

        # Combined bidirectional capture -> summarize
        comb_start = client.post(
            "/api/capture/start",
            json={"direction": "combined", "label": "BIDIR", "auto_stop_sec": 0, "auto_stop_mb": 0},
        ).json()
        assert comb_start["ok"] is True
        comb_file = comb_start["state"]["filename"]
        assert comb_file.startswith("combined_")

        comb_stop = client.post("/api/capture/stop", json={"direction": "combined"}).json()
        assert comb_stop["ok"] is True

        job2_id = client.post("/api/pcaps/summarize", json={"filename": comb_file}).json()["job_id"]
        job2 = {}
        for _ in range(40):
            job2 = client.get(f"/api/jobs/{job2_id}").json()
            if job2["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        assert job2["status"] == "done", job2
        comb_rep = client.get(f"/api/reports/{job2['output_file']}").json()
        assert "Combined (Bidirectional)" in comb_rep["content"]

        # Intermittent blackout simulator (one-shot & stop)
        bo = client.post("/api/blackout/once", json={"drop_sec": 0.2}).json()
        assert bo["ok"] is True
        time.sleep(0.05)
        st_bo = client.get("/api/status").json()["blackout"]
        assert st_bo["running"] is True or st_bo["cycles_completed"] >= 1
        bo_stop = client.post("/api/blackout/stop").json()
        assert bo_stop["ok"] is True
        assert bo_stop["state"]["running"] is False

        # mitmproxy toggle + guide
        mitm_on = client.post("/api/mitm/start", json={"save_flows": True}).json()
        assert mitm_on["ok"] is True
        assert mitm_on["state"]["running"] is True
        guide = client.get("/api/mitm/guide").json()
        assert "mitmproxy" in guide["content"].lower()
        mitm_off = client.post("/api/mitm/stop").json()
        assert mitm_off["ok"] is True
        assert mitm_off["state"]["running"] is False
