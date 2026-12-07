# Throttle & CLI Usage Guide

All CLI commands live in `scripts/network_aliases.sh` and automatically read your configured interfaces (`wan_interface`, `ap_interface`, `ifb_interface`) from `config.json` (or `NETEM_WAN_IFACE`, `NETEM_AP_IFACE`, `NETEM_IFB_IFACE` environment variables).

```bash
source scripts/network_aliases.sh
```

---

## AP / Service Control

| Command | What It Does |
| --- | --- |
| `ap-boot` | Restores AP IP, restarts `nftables`/`hostapd`/`dnsmasq`, and reinitializes `ifb0` mirroring |
| `ap-start` | Starts `nftables`, `hostapd`, `dnsmasq`, and `setup-ifb0` |
| `ap-stop` | Stops `hostapd` and `dnsmasq` |
| `ap-status` | Prints active/failed state of all four services |

---

## Traffic Control Inspection & Reset

| Command | What It Does |
| --- | --- |
| `tcstatus` | Shows active download (`ifb0`), upload (WAN), and ingress mirror rules |
| `tcclear` | Clears download & upload shaping rules while preserving `ifb0` ingress mirroring (use this 99% of the time) |
| `tcreset` | Clears **all** `tc` qdiscs including the ingress mirror (run `ap-boot` afterwards if you want download shaping again) |

---

## Complete Profiles (Bandwidth + Latency + Loss)

Profiles clear existing shaping before applying so you can switch directly between them without calling `tcclear` first.

| Alias | Download | Upload | Latency | Packet Loss |
| --- | --- | --- | --- | --- |
| `profile-good` | 10 Mbps | 5 Mbps | 50 ms ± 10 ms | 1% |
| `profile-bad` | 8 Mbps | 2 Mbps | 250 ms ± 50 ms | 3% (25% burst correlation) |

---

## Single-Dimension Profiles

### Bandwidth Only
| Alias | Rate |
| --- | --- |
| `bandwidth-good` | 10 Mbps down |
| `bandwidth-bad` | 2 Mbps down |

### Latency Only
| Alias | Delay |
| --- | --- |
| `latency-good` | 50 ms ± 10 ms (normal distribution) |
| `latency-bad` | 100 ms ± 40 ms (normal distribution) |

### Packet Loss Only
| Alias | Loss |
| --- | --- |
| `loss-good` | 1% |
| `loss-bad` | 3% (25% burst correlation) |

### Advanced Impairments
| Alias | Effect |
| --- | --- |
| `jitter-good` / `jitter-bad` | 20ms ±10ms / 80ms ±40ms delay variation |
| `corrupt-good` / `corrupt-bad` | 0.5% / 5% random bit-level packet corruption |
| `reorder-good` / `reorder-bad` | 2% / 10% out-of-order packet delivery |
| `duplicate-good` / `duplicate-bad` | 1% / 5% packet duplication |

---

## Packet Capture & Analysis Shortcuts

| Command | What It Does |
| --- | --- |
| `cap-ingress [LABEL]` | Captures download traffic on `ifb0` into `sessions/ingress_YYYYMMDD_HHMMSS[_LABEL].pcap` |
| `cap-egress [LABEL]` | Captures upload traffic on the AP interface into `sessions/egress_YYYYMMDD_HHMMSS[_LABEL].pcap` |
| `cap-combined [LABEL]` | Captures both upload & download in one unified `sessions/combined_YYYYMMDD_HHMMSS[_LABEL].pcap` |
| `pcap-summary <file.pcap>` | Analyzes a `.pcap` file and writes a structured Markdown report in the same directory |
| `md-to-pdf <report.md>` | Converts a Markdown traffic summary into a styled PDF |

---

## Intermittent Blackout Simulator

Uses an isolated `inet netem_blackout` `nftables` table so blackouts never disturb active `tc` shaping rules.

| Command | What It Does |
| --- | --- |
| `blackout-now [SEC]` | Drops 100% of AP traffic immediately for `SEC` seconds (default `5`), then restores |
| `blackout-loop [DROP] [INTERVAL]` | Cycles drops of `DROP` sec every `INTERVAL` sec (defaults `5` / `30`); `Ctrl+C` restores cleanly |
| `blackout-clear` | Immediately deletes blackout rules and restores traffic |

---

## Transparent `mitmproxy` HTTPS Inspection

See [MITMPROXY_GUIDE.md](MITMPROXY_GUIDE.md) for device CA certificate installation instructions.

| Command | What It Does |
| --- | --- |
| `mitm-start` | Redirects AP TCP ports 80/443 to transparent `mitmweb`/`mitmdump` (`Ctrl+C` cleans up automatically) |
| `mitm-stop` | Stops transparent `mitmproxy` and removes the `ip netem_mitm` redirect table |
| `mitm-status` | Checks active `mitmproxy` process and redirect rules |

### Example Workflow

```bash
# 1. Simulate a degraded network
profile-bad

# 2. Capture outbound traffic while testing your app
cap-egress checkout_test
# (Ctrl+C when done)

# 3. Restore normal network conditions
tcclear

# 4. Generate readable Markdown & PDF reports
pcap-summary sessions/egress_*_checkout_test.pcap
md-to-pdf sessions/egress_checkout_test_networksummary_*.md
```
