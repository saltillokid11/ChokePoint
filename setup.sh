#!/usr/bin/env bash
# Interactive installer for Linux Network Emulator & Packet Capture.
# Works on Raspberry Pi OS, Debian, Ubuntu, and other systemd-based Linux distros.
#
# Usage:
#   sudo ./setup.sh             # Interactive full installation
#   ./setup.sh --dry-run        # Preview generated configs without modifying system

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRY_RUN=false
if [[ "${1:-}" == "--dry-run" || "${1:-}" == "--check" ]]; then
  DRY_RUN=true
fi

if [[ "$DRY_RUN" == false && $EUID -ne 0 ]]; then
  echo "Please run with sudo: sudo ./setup.sh"
  echo "Or preview safely with: ./setup.sh --dry-run"
  exit 1
fi

TARGET_USER="${SUDO_USER:-$USER}"
TARGET_HOME="$(eval echo "~$TARGET_USER")"

echo "================================================================"
echo "  ChokePoint — Linux Network Emulator & Packet Capture Installer"
echo "================================================================"
[[ "$DRY_RUN" == true ]] && echo "  [DRY-RUN MODE — no system files or services will be modified]"
echo ""

# Auto-detect network interfaces
ALL_IFACES=()
WAN_DEFAULT="eth0"
AP_DEFAULT="wlan0"

if [[ -d /sys/class/net ]]; then
  for p in /sys/class/net/*; do
    iface="$(basename "$p")"
    [[ "$iface" == "lo" || "$iface" == ifb* ]] && continue
    ALL_IFACES+=("$iface")
    if [[ -d "$p/wireless" ]]; then
      AP_DEFAULT="$iface"
    elif [[ "$iface" == eth* || "$iface" == en* ]]; then
      WAN_DEFAULT="$iface"
    fi
  done
fi

echo "Detected network interfaces: ${ALL_IFACES[*]:-(none)}"
echo ""

read -rp "WAN / Uplink Ethernet interface [$WAN_DEFAULT]: " WAN_IFACE
WAN_IFACE="${WAN_IFACE:-$WAN_DEFAULT}"

read -rp "Wi-Fi Access Point interface [$AP_DEFAULT]: " AP_IFACE
AP_IFACE="${AP_IFACE:-$AP_DEFAULT}"

read -rp "Wi-Fi AP SSID [ChokePointAP]: " AP_SSID
AP_SSID="${AP_SSID:-ChokePointAP}"

while true; do
  read -rsp "Wi-Fi AP Passphrase (8-63 chars) [netem12345]: " AP_PASS
  echo ""
  AP_PASS="${AP_PASS:-netem12345}"
  if [[ ${#AP_PASS} -ge 8 && ${#AP_PASS} -le 63 ]]; then
    break
  fi
  echo "Passphrase must be between 8 and 63 characters."
done

read -rp "Wi-Fi Country Code (2-letter ISO) [US]: " COUNTRY_CODE
COUNTRY_CODE="${COUNTRY_CODE:-US}"

read -rp "Wi-Fi Channel (1-11 for 2.4GHz) [6]: " WIFI_CHANNEL
WIFI_CHANNEL="${WIFI_CHANNEL:-6}"

read -rp "AP Gateway IP [192.168.60.1]: " AP_IP
AP_IP="${AP_IP:-192.168.60.1}"

SUBNET_PREFIX="${AP_IP%.*}"
AP_SUBNET="${SUBNET_PREFIX}.0/24"
DHCP_START="${SUBNET_PREFIX}.50"
DHCP_END="${SUBNET_PREFIX}.150"

read -rp "Web UI Port [8080]: " WEB_PORT
WEB_PORT="${WEB_PORT:-8080}"

read -rp "Install & auto-start Web UI systemd service? (Y/n) [Y]: " INSTALL_WEB_SVC
INSTALL_WEB_SVC="${INSTALL_WEB_SVC:-Y}"

read -rp "Install mitmproxy for optional HTTPS inspection? (y/N) [N]: " INSTALL_MITM
INSTALL_MITM="${INSTALL_MITM:-N}"

echo ""
echo "Summary of configuration:"
echo "  WAN Interface : $WAN_IFACE"
echo "  AP Interface  : $AP_IFACE (SSID: $AP_SSID, Channel: $WIFI_CHANNEL, Country: $COUNTRY_CODE)"
echo "  AP Subnet     : $AP_IP ($AP_SUBNET, DHCP $DHCP_START - $DHCP_END)"
echo "  IFB Interface : ifb0"
echo "  Web UI        : http://0.0.0.0:$WEB_PORT"
echo ""

# Check AP mode capability if iw is installed
if command -v iw >/dev/null 2>&1; then
  if ! iw list 2>/dev/null | grep -qE "^\s+\* AP$"; then
    echo "WARNING: 'iw list' did not report AP mode support. Verify your Wi-Fi adapter supports Master/AP mode."
  fi
fi

# Generate config contents
HOSTAPD_CONF=$(cat <<EOF
country_code=${COUNTRY_CODE}
interface=${AP_IFACE}
driver=nl80211
ssid=${AP_SSID}
hw_mode=g
channel=${WIFI_CHANNEL}
wmm_enabled=1
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
wpa=2
wpa_passphrase=${AP_PASS}
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF
)

DNSMASQ_CONF=$(cat <<EOF
interface=${AP_IFACE}
bind-interfaces
dhcp-range=${DHCP_START},${DHCP_END},255.255.255.0,24h
dhcp-option=option:router,${AP_IP}
dhcp-option=option:dns-server,${AP_IP},1.1.1.1,8.8.8.8
EOF
)

NFTABLES_CONF=$(cat <<EOF
#!/usr/sbin/nft -f
flush ruleset

table inet netem_filter {
    chain forward {
        type filter hook forward priority 0; policy accept;
        iifname "${AP_IFACE}" oifname "${WAN_IFACE}" accept
        iifname "${WAN_IFACE}" oifname "${AP_IFACE}" ct state established,related accept
    }
}

table ip netem_nat {
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname "${WAN_IFACE}" masquerade
    }
}
EOF
)

IFB_SERVICE=$(cat <<EOF
[Unit]
Description=Configure AP static IP and IFB0 ingress mirroring for Network Emulator
After=network-online.target hostapd.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/usr/sbin/ip addr replace ${AP_IP}/24 dev ${AP_IFACE}
ExecStartPre=-/usr/sbin/ip link set ${AP_IFACE} up
ExecStart=${PROJECT_DIR}/scripts/setup-ifb0.sh ${WAN_IFACE} ifb0

[Install]
WantedBy=multi-user.target
EOF
)

WEB_SERVICE=$(cat <<EOF
[Unit]
Description=Linux Network Emulator Web UI
After=network-online.target setup-ifb0.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${PROJECT_DIR}
ExecStart=${PROJECT_DIR}/.venv/bin/python3 -m netem_tool.web_app
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
)

if [[ "$DRY_RUN" == true ]]; then
  echo "--- /etc/hostapd/hostapd.conf ---"
  echo "$HOSTAPD_CONF"
  echo ""
  echo "--- /etc/dnsmasq.d/netem-ap.conf ---"
  echo "$DNSMASQ_CONF"
  echo ""
  echo "--- /etc/nftables.conf ---"
  echo "$NFTABLES_CONF"
  echo ""
  echo "--- /etc/systemd/system/setup-ifb0.service ---"
  echo "$IFB_SERVICE"
  echo ""
  echo "Dry-run complete. Re-run with 'sudo ./setup.sh' on your target Linux host to apply."
  exit 0
fi

# 1. Install system packages (apt-based Linux)
if command -v apt-get >/dev/null 2>&1; then
  echo "[1/7] Installing required packages via apt..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y hostapd dnsmasq nftables iproute2 tcpdump tshark iw python3 python3-venv python3-pip
  if [[ "${INSTALL_MITM^^}" == "Y" ]]; then
    apt-get install -y mitmproxy || echo "Note: apt mitmproxy unavailable; you can install via .venv/bin/pip install mitmproxy"
  fi
else
  echo "[1/7] Non-apt distro detected. Please ensure hostapd, dnsmasq, nftables, iproute2, tcpdump, tshark, iw, and python3-venv are installed."
fi

# 2. Prevent NetworkManager from managing the AP interface (if installed)
echo "[2/7] Configuring interface management..."
if [[ -d /etc/NetworkManager/conf.d ]]; then
  cat <<EOF >/etc/NetworkManager/conf.d/99-netem-unmanaged.conf
[keyfile]
unmanaged-devices=interface-name:${AP_IFACE}
EOF
  systemctl reload NetworkManager 2>/dev/null || true
fi

# Enable IPv4 forwarding
echo "net.ipv4.ip_forward=1" >/etc/sysctl.d/99-netem-forward.conf
sysctl --system >/dev/null

# 3. Write hostapd, dnsmasq, nftables configs
echo "[3/7] Writing hostapd, dnsmasq, and nftables configs..."
echo "$HOSTAPD_CONF" >/etc/hostapd/hostapd.conf
chmod 600 /etc/hostapd/hostapd.conf
if [[ -f /etc/default/hostapd ]]; then
  sed -i 's|^#\?DAEMON_CONF=.*|DAEMON_CONF="/etc/hostapd/hostapd.conf"|' /etc/default/hostapd
fi

mkdir -p /etc/dnsmasq.d
echo "$DNSMASQ_CONF" >/etc/dnsmasq.d/netem-ap.conf

if [[ -f /etc/nftables.conf && ! -f /etc/nftables.conf.bak ]]; then
  cp /etc/nftables.conf /etc/nftables.conf.bak
fi
echo "$NFTABLES_CONF" >/etc/nftables.conf
chmod 755 /etc/nftables.conf

# 4. Write project config.json & create Python virtual environment
echo "[4/7] Creating Python virtual environment and saving config.json..."
python3 - <<PYEOF
import json
from pathlib import Path
cfg_path = Path("$PROJECT_DIR/config.json")
cfg = json.loads(cfg_path.read_text()) if cfg_path.exists() else {}
cfg.update({
    "wan_interface": "$WAN_IFACE",
    "ap_interface": "$AP_IFACE",
    "ifb_interface": "ifb0",
    "ap_ssid": "$AP_SSID",
    "ap_ip": "$AP_IP",
    "ap_subnet": "$AP_SUBNET",
    "dhcp_range_start": "$DHCP_START",
    "dhcp_range_end": "$DHCP_END",
    "web_port": int("$WEB_PORT"),
    "dry_run": False,
})
cfg_path.write_text(json.dumps(cfg, indent=2) + "\n")
PYEOF

sudo -u "$TARGET_USER" python3 -m venv "$PROJECT_DIR/.venv"
sudo -u "$TARGET_USER" "$PROJECT_DIR/.venv/bin/pip" install --upgrade pip -q
sudo -u "$TARGET_USER" "$PROJECT_DIR/.venv/bin/pip" install -r "$PROJECT_DIR/requirements.txt" -q
mkdir -p "$PROJECT_DIR/sessions"
chown -R "$TARGET_USER:$TARGET_USER" "$PROJECT_DIR/sessions" "$PROJECT_DIR/config.json"

# 5. Install systemd units
echo "[5/7] Installing systemd services..."
chmod +x "$PROJECT_DIR/scripts/setup-ifb0.sh" "$PROJECT_DIR/launch_ui.sh" "$PROJECT_DIR/pcap_summary.py" "$PROJECT_DIR/md_to_pdf.py"
echo "$IFB_SERVICE" >/etc/systemd/system/setup-ifb0.service

if [[ "${INSTALL_WEB_SVC^^}" == "Y" ]]; then
  echo "$WEB_SERVICE" >/etc/systemd/system/netem-web.service
fi

systemctl daemon-reload
systemctl unmask hostapd 2>/dev/null || true
systemctl enable nftables hostapd dnsmasq setup-ifb0

# Bring up static IP on AP interface and start services
rfkill unblock wifi 2>/dev/null || true
ip addr replace "${AP_IP}/24" dev "$AP_IFACE" 2>/dev/null || true
ip link set "$AP_IFACE" up 2>/dev/null || true
systemctl restart nftables hostapd dnsmasq setup-ifb0

if [[ "${INSTALL_WEB_SVC^^}" == "Y" ]]; then
  systemctl enable --now netem-web.service
fi

# 6. Install shell aliases into user's ~/.bashrc
echo "[6/7] Installing CLI aliases into $TARGET_HOME/.bashrc..."
ALIAS_LINE="source \"$PROJECT_DIR/scripts/network_aliases.sh\""
if [[ -f "$TARGET_HOME/.bashrc" ]] && ! grep -Fq "network_aliases.sh" "$TARGET_HOME/.bashrc"; then
  {
    echo ""
    echo "# ChokePoint CLI aliases"
    echo "$ALIAS_LINE"
  } >>"$TARGET_HOME/.bashrc"
fi

# 7. Final check
echo "[7/7] Verifying services..."
systemctl --no-pager is-active hostapd dnsmasq nftables setup-ifb0 || true

HOST_IP=$(hostname -I | awk '{print $1}')
echo ""
echo "================================================================"
echo "  Setup complete!"
echo "  Wi-Fi AP SSID : $AP_SSID"
echo "  Web UI        : http://${HOST_IP:-localhost}:${WEB_PORT}"
echo "  CLI Aliases   : run 'source ~/.bashrc' then 'tcstatus'"
echo "================================================================"
