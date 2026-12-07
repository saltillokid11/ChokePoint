# Setup Guide — Raspberry Pi & Generic Linux Devices

This guide covers setting up any Linux host (Raspberry Pi 4/5, Ubuntu/Debian mini-PC, or Linux laptop) with an Ethernet uplink and an AP-capable Wi-Fi adapter as a transparent Network Emulator & Packet Capture appliance.

## Prerequisites

- **Hardware**:
  - Wired Ethernet connection to your router (e.g., `eth0` or `enp*`)
  - Wi-Fi adapter supporting AP (Master) mode (built-in Raspberry Pi Wi-Fi or USB Wi-Fi dongle)
- **OS**: Debian, Ubuntu, Raspberry Pi OS (Bookworm/Trixie), or any systemd-based Linux distribution
- **Check AP mode support**:
  ```bash
  iw list | grep -A 8 "Supported interface modes"
  ```
  Verify `* AP` appears in the output.

---

## Option A: Automated Interactive Installer (Recommended)

1. Preview what will be generated without touching any system files:
   ```bash
   ./setup.sh --dry-run
   ```
2. Run the interactive installer:
   ```bash
   sudo ./setup.sh
   ```
   The installer will:
   - Auto-detect your Ethernet (WAN) and Wi-Fi (AP) interfaces (you can override them at the prompts).
   - Install `hostapd`, `dnsmasq`, `nftables`, `iproute2`, `tcpdump`, `tshark`, `iw`, and `python3-venv`.
   - Configure NetworkManager (if present) to leave the AP interface unmanaged so `hostapd` controls it cleanly.
   - Enable IPv4 forwarding (`/etc/sysctl.d/99-netem-forward.conf`).
   - Write `/etc/hostapd/hostapd.conf`, `/etc/dnsmasq.d/netem-ap.conf`, `/etc/nftables.conf`, and `/etc/systemd/system/setup-ifb0.service`.
   - Create `.venv`, install Python dependencies, write `config.json`, optionally install `netem-web.service`, and add CLI aliases to `~/.bashrc`.

3. Reload your shell and verify:
   ```bash
   source ~/.bashrc
   ap-status
   tcstatus
   ```

---

## Option B: Manual Verification & Troubleshooting

### Check all services at once
```bash
sudo systemctl status hostapd dnsmasq nftables setup-ifb0
```

### After a reboot
All four services auto-start on boot. If anything looks out of sync (e.g., after hot-plugging a USB Wi-Fi dongle), run:
```bash
ap-boot
```

### Wi-Fi blocked by rfkill
```bash
sudo rfkill unblock wifi
sudo systemctl restart hostapd
```

### Test device connects to Wi-Fi but has no internet
1. Confirm IP forwarding is enabled: `sysctl net.ipv4.ip_forward` (should be `1`).
2. Confirm NAT masquerade rules are loaded: `sudo nft list ruleset`.
3. Confirm the AP interface has its static IP (`192.168.60.1/24`): `ip addr show <ap_iface>`.
4. Confirm `dnsmasq` is listening on the AP interface: `sudo ss -ulpn | grep 67`.

### Download throttling has no effect
Verify `ifb0` exists and WAN ingress traffic is mirrored to it:
```bash
tcstatus
```
Under `Ingress Mirror`, you should see a `mirred (Egress Redirect to device ifb0)` rule. If missing, run:
```bash
sudo ./scripts/setup-ifb0.sh
```

### Changing interfaces later
Edit `config.json` (`wan_interface`, `ap_interface`, `ifb_interface`, `ap_ssid`, `web_port`) and re-run `sudo ./setup.sh` (or update the systemd/hostapd/dnsmasq/nftables configs directly).
