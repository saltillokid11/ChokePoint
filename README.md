<p align="center">
  <img src="static/logo.svg" alt="ChokePoint Logo" width="112" height="112" />
</p>

<h1 align="center">ChokePoint</h1>

<p align="center">
  <a href="https://github.com/saltillokid11/ChokePoint/actions/workflows/ci.yml">
    <img src="https://github.com/saltillokid11/ChokePoint/actions/workflows/ci.yml/badge.svg" alt="CI Status" />
  </a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Raspberry%20Pi-0f355c?logo=linux&logoColor=white" alt="Platform: Linux | Raspberry Pi" />
</p>

<p align="center">
  <strong>Turn a Raspberry Pi — or any Linux machine with Ethernet + Wi-Fi — into an inline Wi-Fi Access Point for real-world network emulation, packet capture, and automated traffic analysis.</strong>
</p>

ChokePoint sits transparently between your test devices (phones, tablets, VR headsets, IoT hardware, laptops, consoles) and the internet. Because every packet physically traverses your Linux host, you can:

- **Shape real kernel-level network conditions** — download/upload bandwidth caps, latency, jitter, packet loss, packet reordering, duplication, and bit-level corruption across **all protocols** (TCP, UDP, QUIC, DNS, WebRTC, game protocols — not just HTTP).
- **Simulate intermittent Wi-Fi blackouts** — periodically drop 100% of forwarded traffic for *X* seconds every *Y* seconds (or trigger an instant one-shot drop) without disturbing active `tc` shaping rules.
- **Capture raw `.pcap` files effortlessly** — record separate Ingress (Download), Egress (Upload), or Combined (Bidirectional) captures with session labels and auto-stop limits by duration or file size.
- **Auto-interpret PCAPs into readable Markdown & styled PDF reports** — no digging through Wireshark manually. Get instant Traffic Overviews, automated Security Flags, Protocol Distributions, Top Conversations, External IPs, DNS Queries, TLS/QUIC SNI hostnames, Port Usage, Protocol Hierarchy, and SHA-256/SHA-1 integrity hashes.
- **Inspect decrypted HTTPS payloads on demand** — optional one-click transparent `mitmproxy` toggle (`mitmweb` UI + CA cert download + setup guide).
- **Control everything from any browser on your LAN** — responsive FastAPI Web UI (with Light & Dark Mode) plus a complete suite of CLI shell aliases.

<p align="center">
  <img src="docs/screenshots/dashboard-dark.png" alt="ChokePoint Web UI — Dark Mode & PCAP Summary" width="900" />
</p>

---

## Table of Contents

1. [Why ChokePoint vs. HTTP Proxies?](#why-chokepoint-vs-http-proxies)
2. [Hardware & OS Requirements](#hardware--os-requirements)
3. [Network Architecture](#network-architecture)
4. [Quick Start](#quick-start)
   - [Option 1: Safe Local Preview (`--dry-run`)](#option-1-safe-local-preview---dry-run)
   - [Option 2: Full Installation on Raspberry Pi / Linux](#option-2-full-installation-on-raspberry-pi--linux)
5. [Web UI Walkthrough](#web-ui-walkthrough)
6. [Automated PCAP Reports (Markdown & PDF)](#automated-pcap-reports-markdown--pdf)
7. [CLI Shell Aliases](#cli-shell-aliases)
8. [Configuration (`config.json` & Environment Variables)](#configuration-configjson--environment-variables)
9. [REST API Reference](#rest-api-reference)
10. [Repository Structure](#repository-structure)
11. [Troubleshooting](#troubleshooting)
12. [Security & Responsible Use](#security--responsible-use)

---

## Why ChokePoint vs. HTTP Proxies?

Tools like Charles Proxy or Fiddler are great for HTTP/HTTPS web debugging, but they only operate at the HTTP application layer and require configuring proxy settings on every device.

| Capability | HTTP Proxy (Charles / Fiddler) | ChokePoint (Inline Linux AP) |
| --- | --- | --- |
| **Zero client setup** (just join Wi-Fi) | No (manual proxy config per device) | **Yes** |
| **Real kernel-level packet loss, jitter, reorder, corrupt** | Simulated at HTTP layer | **Yes (`tc netem` on real IP packets)** |
| **UDP / QUIC / WebRTC / Gaming / IoT protocols** | Missed or bypassed | **Fully shaped & captured** |
| **Intermittent complete network blackouts** | Not natively | **Yes (isolated `nftables` drop table)** |
| **Raw `.pcap` + auto-generated Markdown & PDF reports** | HAR / HTTP sessions only | **Yes (Wireshark-compatible `.pcap` + `.md`/`.pdf`)** |
| **Optional HTTPS payload decryption** | Built-in | **Optional toggle via transparent `mitmproxy`** |
| **Works on locked-down devices (VR headsets, IoT, TVs)** | Often blocked | **Yes** |

---

## Hardware & OS Requirements

- **Device:** Raspberry Pi 4 / 5, mini-PC, or any Linux desktop/laptop.
- **Network Interfaces:**
  1. **WAN / Uplink:** Wired Ethernet connected to your router (`eth0`, `enp*`, etc.)
  2. **Wi-Fi AP:** Built-in or USB Wi-Fi adapter that supports **AP (Master) mode**.
     - Check AP support on your Linux box:
       ```bash
       iw list | grep -A 8 "Supported interface modes"
       ```
       Confirm `* AP` is listed.
- **Operating System:** Debian, Ubuntu, Raspberry Pi OS (Bookworm/Trixie), or any systemd-based Linux distribution with Python 3.10+.
- **Throughput note:** Raspberry Pi onboard Wi-Fi typically handles ~50–70 Mbps comfortably, which is plenty for mobile, VR, IoT, and QA testing. For higher speeds, plug in a dual-band USB Wi-Fi adapter that supports AP mode.

---

## Network Architecture

```text
                       ┌────────────────────────────────────────────────┐
Internet ─── Router ───┤ WAN  (eth0 / enp*, DHCP)                       │
                       │                   ChokePoint                   │
Test Device ───────────┤ AP   (wlan0 / wlp*, 192.168.60.1 — Wi-Fi AP)   │
                       └────────────────────────────────────────────────┘

Download path:  WAN ingress ──► ifb0 (HTB + netem shaping) ──► AP ──► Test Device
Upload path:    Test Device ──► AP ──► WAN root (TBF shaping) ──► Internet
```

### Under the Hood
- **`hostapd`** — Broadcasts the Wi-Fi Access Point (default SSID: `ChokePointAP`).
- **`dnsmasq`** — Assigns DHCP leases (`192.168.60.50–150`) and DNS to connected test devices.
- **`nftables`** — Handles NAT masquerading and forwarding between the AP and WAN interfaces.
  - **Blackout Simulator** uses an isolated `inet netem_blackout` table (forward hook, priority `-10`) so drops never touch your `tc` qdiscs.
  - **Optional `mitmproxy`** uses an isolated `ip netem_mitm` table (`prerouting` redirect TCP `80`/`443` → `:8081`) so toggling it off leaves base firewall rules intact.
- **`ifb0` (`setup-ifb0.service`)** — Mirrors all WAN ingress packets onto a virtual `ifb0` interface so Linux `tc` can shape **download** bandwidth (HTB) and impairments (`netem`) just as cleanly as upload (TBF on WAN root).
- **`tcpdump` + `tshark` / Python fallback** — Captures standard `.pcap` files and dissects them into human-readable reports.

---

## Quick Start

### Option 1: Safe Local Preview (`--dry-run`)

Want to explore the Web UI, test report generation, or develop locally **without** root privileges or modifying your machine's networking?

```bash
git clone git@github.com:saltillokid11/ChokePoint.git
cd ChokePoint

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

./launch_ui.sh --dry-run
```

Open **`http://127.0.0.1:8080`** in your browser. Dry-run mode simulates `tc`, `nftables`, `mitmproxy`, and `tcpdump` (even writing sample `.pcap` files so you can test the full **Capture → Summarize → View → Export PDF** pipeline immediately).

### Option 2: Full Installation on Raspberry Pi / Linux

1. **Preview the generated system configs safely (read-only):**
   ```bash
   ./setup.sh --dry-run
   ```
   `setup.sh` auto-detects your Ethernet and Wi-Fi interface names (e.g., `eth0`/`wlan0` on Raspberry Pi or `enp*`/`wlp*` on x86 Linux) and shows the exact `hostapd`, `dnsmasq`, `nftables`, and `systemd` configs it will write.

2. **Run the interactive installer:**
   ```bash
   sudo ./setup.sh
   ```
   The installer will:
   - Install `hostapd`, `dnsmasq`, `nftables`, `iproute2`, `tcpdump`, `tshark`, `iw`, `python3-venv` (and optionally `mitmproxy`).
   - Mark the AP interface unmanaged in NetworkManager (if present) and enable IPv4 forwarding.
   - Configure and enable `hostapd`, `dnsmasq`, `nftables`, `setup-ifb0.service`, and optionally `netem-web.service` (auto-starting the Web UI on boot).
   - Create `.venv`, write `config.json`, and add CLI aliases to `~/.bashrc`.

3. **Connect & open the dashboard:**
   - Connect your test device to the Wi-Fi AP (`ChokePointAP`).
   - From any computer or phone on your LAN, open **`http://<chokepoint-lan-ip>:8080`**.
   - Load CLI aliases in your current shell:
     ```bash
     source ~/.bashrc
     tcstatus
     ```

For manual steps and distro-specific notes, see [SETUP.md](SETUP.md).

---

## Web UI Walkthrough

ChokePoint's browser UI uses a two-panel layout with a **Dark Mode** toggle in the top bar alongside live `systemd` service health pills (`hostapd`, `dnsmasq`, `nftables`, `setup-ifb0`).

<details>
<summary>View Light Mode &amp; Reference Guide screenshot</summary>
<p align="center">
  <img src="docs/screenshots/dashboard-light.png" alt="ChokePoint Web UI — Light Mode & Reference Guide" width="900" />
</p>
</details>

### Left Panel — Live Controls
1. **Connected Devices** — Lists every client on the AP (MAC address, IP, hostname, connection duration) so you can verify only your target test device is generating traffic.
2. **Network Monitor** — Real-time `↓ RX` and `↑ TX` KB/s on the AP interface, active shaping summary, and an expandable raw `tc` rules inspector.
3. **Network Settings** — Adjust any combination of:
   - **Download Speed (Mbps)** / **Upload Speed (Mbps)**
   - **Delay (ms)** / **Jitter (ms)** *(normal distribution)*
   - **Packet Loss (%)**
   - **Reordering (%)** *(auto-adds a 1 ms base delay if Delay is 0)*
   - **Duplication (%)**
   - **Corruption (%)** *(random bit-level errors)*
   - Includes **Apply Settings**, **Reset All**, and one-click **Quick Presets** (`Good`, `Bad`, `Clear`).
4. **Intermittent Blackout Simulator** — Configure **Drop Duration (sec)**, **Online Interval (sec)**, and **Cycles (`0 = ∞`)**, then run **Start Blackout Loop** or **Drop Now (One-Shot)**. Displays a live countdown badge and restores traffic immediately on **Stop & Restore**.
5. **Packet Capture** — Set an optional **Session Label** (e.g., `login_test`) and optional **Auto-stop** limits by seconds or megabytes (`0 = no limit`):
   - **Ingress (Download)** — captures on `ifb0` → `sessions/ingress_YYYYMMDD_HHMMSS[_LABEL].pcap`
   - **Egress (Upload)** — captures on AP interface (`-Q in`) → `sessions/egress_YYYYMMDD_HHMMSS[_LABEL].pcap`
   - **Combined (Bidirectional)** — captures both directions in one file → `sessions/combined_YYYYMMDD_HHMMSS[_LABEL].pcap`
   - Plus **Start Both** (Ingress + Egress) and **Stop All**.
6. **HTTPS Inspection (`mitmproxy`)** — One-click toggle to start transparent HTTP/HTTPS interception (`80`/`443` → `:8081`), open the **`mitmweb` UI** (`:8082`), download the **CA Cert**, or open the built-in **Setup Guide** ([MITMPROXY_GUIDE.md](MITMPROXY_GUIDE.md)).
7. **Status Log** — Timestamped audit trail of every shaping rule, capture event, blackout transition, and report export.

### Right Panel — Reference & Analysis
- **Reference Guide tab** — Quick reference explaining each network impairment parameter and typical Good / Noticeable / Severe thresholds.
- **PCAP Summary tab** — Browse `.pcap` files in `sessions/`, click **Generate Summary** to watch live `[1/10] … [10/10]` progress, open generated `.md` reports in a formatted preview modal (with Raw Markdown toggle), and click **Export to PDF** to generate and download a styled PDF report.

---

## Automated PCAP Reports (Markdown & PDF)

ChokePoint turns raw `.pcap`/`.pcapng` captures into structured, shareable reports using `tshark`/`capinfos` when installed (with a built-in pure-Python PCAP fallback parser if `tshark` is unavailable).

Every generated report includes:
1. **Header & Capture Metadata** — Auto-detected direction (*Ingress*, *Egress*, or *Combined*), source file, size, interface, duration, packet count, and start timestamp.
2. **Traffic Overview** — Total packets, total bytes, duration, average packet rate, local IPs, and primary endpoint TX/RX breakdown.
3. **Automated Security Flags** — Starting-point heuristics tagged `HIGH`, `MEDIUM`, or `INFO`:
   - `HIGH`: Cleartext HTTP traffic (port 80 / unencrypted HTTP payloads)
   - `HIGH`: Traffic targeting known suspicious/attacker ports (`23`, `1337`, `4444`, `5555`, `6667`, `31337`)
   - `MEDIUM`: Possible DNS tunneling (queried domain names > 52 characters)
   - `MEDIUM`: High outbound upload ratio on egress (≥ 80% TX)
   - `INFO`: High traffic concentration to a single external IP (≥ 60% of external volume)
   - `INFO`: Elevated number of unique external IPs (≥ 20)
4. **Protocol Distribution** — Packets, bytes, and % share across TCP, TLS, UDP, QUIC, DNS, HTTP, and ICMP.
5. **Top 15 Conversations (by volume)** — Ranked IP pairs with directional packet/byte counts and duration.
6. **Top External IPs (by volume)** — All public IPs contacted, TX/RX split, and unique external IP count.
7. **DNS Queries** — Deduplicated sorted list of every domain looked up (even when connections were encrypted).
8. **TLS / QUIC Hostnames (SNI)** — Hostnames extracted from encrypted TLS/QUIC handshakes confirming actual connections.
9. **Port Usage** — Top TCP & UDP destination ports annotated with well-known services (`443 HTTPS/TLS or QUIC`, `53 DNS`, `80 HTTP`, `123 NTP`, etc.).
10. **Full Protocol Hierarchy** — Raw protocol layer tree with exact frame and byte counts.
11. **Capture File Details** — Encapsulation type plus **SHA-256** and **SHA-1** hashes for chain-of-custody verification.

### CLI Usage for Standalone Analysis
```bash
# Generate Markdown summary from any .pcap/.pcapng file
.venv/bin/python3 pcap_summary.py sessions/combined_20260428_212347_TEST.pcap

# Export Markdown summary to styled PDF
.venv/bin/python3 md_to_pdf.py sessions/combined_TEST_networksummary_20260428_212602.md
```

---

## CLI Shell Aliases

Sourcing `scripts/network_aliases.sh` (automatically added to `~/.bashrc` by `setup.sh`) gives you fast terminal shortcuts that dynamically read your interfaces from `config.json`:

| Category | Commands |
| --- | --- |
| **AP & Services** | `ap-boot`, `ap-start`, `ap-stop`, `ap-status` |
| **Traffic Control** | `tcstatus`, `tcclear`, `tcreset` |
| **Complete Profiles** | `profile-good` *(10M/5M, 50ms±10ms, 1% loss)*, `profile-bad` *(8M/2M, 250ms±50ms, 3% burst loss)* |
| **Single-Dimension** | `bandwidth-good/bad`, `latency-good/bad`, `loss-good/bad`, `jitter-good/bad`, `corrupt-good/bad`, `reorder-good/bad`, `duplicate-good/bad` |
| **Blackout Simulator** | `blackout-now [sec]`, `blackout-loop [drop] [interval]`, `blackout-clear` |
| **Packet Capture** | `cap-ingress [LABEL]`, `cap-egress [LABEL]`, `cap-combined [LABEL]` |
| **Reports** | `pcap-summary <file.pcap>`, `md-to-pdf <report.md>` |
| **HTTPS Inspection** | `mitm-start`, `mitm-stop`, `mitm-status` |

See [THROTTLE_USAGE_GUIDE.md](THROTTLE_USAGE_GUIDE.md) for exact parameters and examples.

---

## Configuration (`config.json` & Environment Variables)

Runtime settings live in [`config.json`](config.json) (automatically populated by `setup.sh`):

```json
{
  "wan_interface": "eth0",
  "ap_interface": "wlan0",
  "ifb_interface": "ifb0",
  "ap_ssid": "ChokePointAP",
  "ap_ip": "192.168.60.1",
  "ap_subnet": "192.168.60.0/24",
  "dhcp_range_start": "192.168.60.50",
  "dhcp_range_end": "192.168.60.150",
  "dnsmasq_leases_path": "/var/lib/misc/dnsmasq.leases",
  "sessions_dir": "sessions",
  "web_host": "0.0.0.0",
  "web_port": 8080,
  "mitm_port": 8081,
  "mitm_web_port": 8082,
  "dry_run": false
}
```

Any setting can also be overridden via environment variables: `NETEM_CONFIG`, `NETEM_WAN_IFACE`, `NETEM_AP_IFACE`, `NETEM_IFB_IFACE`, `NETEM_AP_SSID`, `NETEM_SESSIONS_DIR`, `NETEM_WEB_HOST`, `NETEM_WEB_PORT`, and `NETEM_DRY_RUN=1`.

---

## REST API Reference

The FastAPI backend exposes clean JSON endpoints (interactive Swagger docs available at `http://<host>:8080/docs`):

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/status` | `GET` | Full state: config, services, live RX/TX, throttle, `tc` rules, blackout, captures, `mitmproxy`, logs |
| `/api/devices` | `GET` | Connected Wi-Fi AP clients |
| `/api/throttle/apply` | `POST` | Apply custom bandwidth / delay / jitter / loss / reorder / duplicate / corrupt |
| `/api/throttle/preset/{name}` | `POST` | Apply `good`, `bad`, or `clear` |
| `/api/throttle/reset` | `POST` | Clear all `tc` shaping rules |
| `/api/blackout/start` | `POST` | Start recurring blackout loop (`drop_sec`, `interval_sec`, `cycles`) |
| `/api/blackout/once` | `POST` | Trigger a single immediate drop (`drop_sec`) |
| `/api/blackout/stop` | `POST` | Stop blackout simulator & restore traffic |
| `/api/capture/start` | `POST` | Start `ingress`, `egress`, `combined`, or `both` captures |
| `/api/capture/stop` | `POST` | Stop `ingress`, `egress`, `combined`, `both`, or `all` captures |
| `/api/pcaps` | `GET` | List `.pcap`/`.pcapng` files in `sessions/` |
| `/api/pcaps/summarize` | `POST` | Start async PCAP-to-Markdown summary job |
| `/api/jobs/{job_id}` | `GET` | Poll summary job progress & output |
| `/api/reports` | `GET` | List generated `.md` and `.pdf` reports |
| `/api/reports/{filename}/pdf` | `POST` | Export a Markdown report to styled PDF |
| `/api/mitm/start` / `stop` | `POST` | Enable/disable transparent `mitmproxy` & redirect rules |
| `/api/mitm/cert` | `GET` | Download `mitmproxy-ca-cert.pem` |

---

## Repository Structure

```text
ChokePoint/
├── config.json                 # Interface, AP, preset, and port configuration
├── setup.sh                    # Interactive Linux / Raspberry Pi installer (--dry-run supported)
├── launch_ui.sh                # Launches the FastAPI Web UI (--dry-run supported)
├── pcap_summary.py             # Standalone CLI wrapper for PCAP -> Markdown
├── md_to_pdf.py                # Standalone CLI wrapper for Markdown -> PDF
├── requirements.txt            # Python dependencies
├── pyproject.toml              # Project & pytest metadata
├── netem_tool/
│   ├── config.py               # Config loader & env overrides
│   ├── traffic_control.py      # Linux tc (HTB + netem + TBF) controller
│   ├── blackout.py             # Isolated nftables blackout/drop simulator
│   ├── monitor.py              # AP clients, live RX/TX rates, service checks
│   ├── capture.py              # Concurrent ingress/egress/combined tcpdump manager
│   ├── mitm.py                 # Transparent mitmproxy process + nftables redirect
│   ├── pcap_summary.py         # tshark + pure-Python fallback PCAP analyzer
│   ├── md_to_pdf.py            # ReportLab styled PDF generator
│   └── web_app.py              # FastAPI server & REST API
├── static/
│   ├── index.html              # Responsive Web UI
│   ├── styles.css              # Light & Dark mode styling
│   └── app.js                  # Dashboard client & Markdown preview modal
├── scripts/
│   ├── setup-ifb0.sh           # IFB virtual interface & WAN ingress mirroring
│   └── network_aliases.sh      # CLI shell aliases & functions
├── tests/
│   └── test_netem_tool.py      # End-to-end pytest suite
├── sessions/                   # Generated .pcap, .md, .pdf, and .mitm files
├── SETUP.md                    # Detailed Linux / Raspberry Pi setup & troubleshooting
├── THROTTLE_USAGE_GUIDE.md     # Complete CLI alias & profile reference
└── MITMPROXY_GUIDE.md          # Transparent HTTPS CA install guide (Android/iOS/Desktop)
```

---

## Running Tests

```bash
.venv/bin/pytest -v
```

The test suite verifies `tc` command generation in dry-run mode, synthetic PCAP dissection (DNS, TLS SNI, HTTP, QUIC, security flags), styled PDF generation, combined bidirectional capture, blackout simulator lifecycle, `mitmproxy` toggle, and all FastAPI REST endpoints (including path-traversal protection).

---

## Troubleshooting

- **Services out of sync after a reboot or USB Wi-Fi hot-plug:** Run `ap-boot` (or `sudo systemctl restart nftables hostapd dnsmasq setup-ifb0`).
- **Download throttling doesn't take effect:** Run `tcstatus` and confirm `Ingress Mirror` shows `mirred (Egress Redirect to device ifb0)`. If missing, run `sudo ./scripts/setup-ifb0.sh`.
- **Wi-Fi blocked by `rfkill`:** Run `sudo rfkill unblock wifi && sudo systemctl restart hostapd`.
- **Blackout or `mitmproxy` left rules behind after a crash:** Run `blackout-clear` (`sudo nft delete table inet netem_blackout`) or `mitm-stop` (`sudo nft delete table ip netem_mitm`).

See [SETUP.md](SETUP.md) and [MITMPROXY_GUIDE.md](MITMPROXY_GUIDE.md) for more detailed diagnostics.

---

## Security & Responsible Use

ChokePoint is built for **QA testing, performance engineering, and network diagnostics on your own devices and lab networks**.
- Bind the Web UI to a trusted LAN (do not expose port `8080` or `mitmweb` port `8082` to the public internet).
- Only install the `mitmproxy` CA certificate on dedicated test devices you own, and disable `mitmproxy` when finished.
