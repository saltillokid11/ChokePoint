# Linux Network Emulator — Shell Aliases & Helper Functions
# Source this file from ~/.bashrc:
#   source /path/to/network_proxy_tool/scripts/network_aliases.sh

_netem_project_dir() {
  if [[ -n "${NETEM_DIR:-}" ]]; then
    echo "$NETEM_DIR"
  else
    local src="${BASH_SOURCE[0]}"
    echo "$(cd "$(dirname "$src")/.." && pwd)"
  fi
}

_netem_cfg() {
  local key="$1"
  local fallback="$2"
  local cfg="$(_netem_project_dir)/config.json"
  if [[ -f "$cfg" ]] && command -v python3 >/dev/null 2>&1; then
    python3 -c "import json; print(json.load(open('$cfg')).get('$key', '$fallback'))" 2>/dev/null || echo "$fallback"
  else
    echo "$fallback"
  fi
}

_netem_wan() { echo "${NETEM_WAN_IFACE:-$(_netem_cfg wan_interface eth0)}"; }
_netem_ap()  { echo "${NETEM_AP_IFACE:-$(_netem_cfg ap_interface wlan0)}"; }
_netem_ifb() { echo "${NETEM_IFB_IFACE:-$(_netem_cfg ifb_interface ifb0)}"; }

# ---------------------------------------------------------------------------
# AP / Service Control
# ---------------------------------------------------------------------------

ap-boot() {
  local ap_ip
  ap_ip="$(_netem_cfg ap_ip 192.168.60.1)"
  echo "Restarting AP services and IFB mirroring..."
  sudo sysctl -w net.ipv4.ip_forward=1 >/dev/null
  sudo ip addr replace "${ap_ip}/24" dev "$(_netem_ap)" 2>/dev/null || true
  sudo ip link set "$(_netem_ap)" up
  sudo systemctl restart nftables hostapd dnsmasq
  sudo "$(_netem_project_dir)/scripts/setup-ifb0.sh" "$(_netem_wan)" "$(_netem_ifb)"
  ap-status
}

ap-start() {
  sudo systemctl start nftables hostapd dnsmasq setup-ifb0
}

ap-stop() {
  sudo systemctl stop hostapd dnsmasq
}

ap-status() {
  sudo systemctl status hostapd dnsmasq nftables setup-ifb0 --no-pager -l | grep -E "●|Active:" || true
}

# ---------------------------------------------------------------------------
# Traffic Control Helpers
# ---------------------------------------------------------------------------

tcstatus() {
  local wan ifb
  wan="$(_netem_wan)"
  ifb="$(_netem_ifb)"
  echo "=== Download ($ifb) ==="
  tc qdisc show dev "$ifb" 2>/dev/null || echo "(interface $ifb not found)"
  tc class show dev "$ifb" 2>/dev/null || true
  echo ""
  echo "=== Upload ($wan) ==="
  tc qdisc show dev "$wan" 2>/dev/null || echo "(interface $wan not found)"
  echo ""
  echo "=== Ingress Mirror ($wan -> $ifb) ==="
  tc filter show dev "$wan" parent ffff: 2>/dev/null || true
}

tcclear() {
  local wan ifb
  wan="$(_netem_wan)"
  ifb="$(_netem_ifb)"
  sudo tc qdisc del dev "$ifb" root 2>/dev/null || true
  sudo tc qdisc del dev "$wan" root 2>/dev/null || true
  echo "Cleared download ($ifb) and upload ($wan) shaping rules (ingress mirror preserved)."
}

tcreset() {
  local wan ifb
  wan="$(_netem_wan)"
  ifb="$(_netem_ifb)"
  sudo tc qdisc del dev "$ifb" root 2>/dev/null || true
  sudo tc qdisc del dev "$wan" root 2>/dev/null || true
  sudo tc qdisc del dev "$wan" ingress 2>/dev/null || true
  echo "Cleared ALL tc qdiscs including ingress mirror. Run 'ap-boot' or setup-ifb0.sh to re-enable download shaping."
}

_tc_apply_down_htb_netem() {
  local down_rate="$1"
  local up_rate="$2"
  shift 2
  local wan ifb
  wan="$(_netem_wan)"
  ifb="$(_netem_ifb)"
  tcclear >/dev/null
  if [[ -n "$down_rate" ]]; then
    sudo tc qdisc add dev "$ifb" root handle 1: htb default 10
    sudo tc class add dev "$ifb" parent 1: classid 1:10 htb rate "$down_rate" ceil "$down_rate"
    if [[ $# -gt 0 ]]; then
      sudo tc qdisc add dev "$ifb" parent 1:10 handle 10: netem "$@"
    fi
  elif [[ $# -gt 0 ]]; then
    sudo tc qdisc add dev "$ifb" root netem "$@"
  fi
  if [[ -n "$up_rate" ]]; then
    sudo tc qdisc add dev "$wan" root tbf rate "$up_rate" burst 64kbit latency 400ms
  fi
}

# ---------------------------------------------------------------------------
# Complete Profiles (bandwidth + latency + loss)
# ---------------------------------------------------------------------------

profile-good() {
  _tc_apply_down_htb_netem 10mbit 5mbit delay 50ms 10ms distribution normal loss 1%
  echo "Applied profile-good: 10 Mbps down, 5 Mbps up, 50ms ±10ms delay, 1% loss"
}

profile-bad() {
  _tc_apply_down_htb_netem 8mbit 2mbit delay 250ms 50ms distribution normal loss 3% 25%
  echo "Applied profile-bad: 8 Mbps down, 2 Mbps up, 250ms ±50ms delay, 3% loss (25% burst)"
}

# ---------------------------------------------------------------------------
# Bandwidth Only
# ---------------------------------------------------------------------------

bandwidth-good() {
  _tc_apply_down_htb_netem 10mbit ""
  echo "Applied bandwidth-good: 10 Mbps down"
}

bandwidth-bad() {
  _tc_apply_down_htb_netem 2mbit ""
  echo "Applied bandwidth-bad: 2 Mbps down"
}

# ---------------------------------------------------------------------------
# Latency Only
# ---------------------------------------------------------------------------

latency-good() {
  _tc_apply_down_htb_netem "" "" delay 50ms 10ms distribution normal
  echo "Applied latency-good: 50ms ±10ms"
}

latency-bad() {
  _tc_apply_down_htb_netem "" "" delay 100ms 40ms distribution normal
  echo "Applied latency-bad: 100ms ±40ms"
}

# ---------------------------------------------------------------------------
# Packet Loss Only
# ---------------------------------------------------------------------------

loss-good() {
  _tc_apply_down_htb_netem "" "" loss 1%
  echo "Applied loss-good: 1%"
}

loss-bad() {
  _tc_apply_down_htb_netem "" "" loss 3% 25%
  echo "Applied loss-bad: 3% (25% burst)"
}

# ---------------------------------------------------------------------------
# Advanced Impairments
# ---------------------------------------------------------------------------

jitter-good() {
  _tc_apply_down_htb_netem "" "" delay 20ms 10ms distribution normal
  echo "Applied jitter-good: 20ms ±10ms"
}

jitter-bad() {
  _tc_apply_down_htb_netem "" "" delay 80ms 40ms distribution normal
  echo "Applied jitter-bad: 80ms ±40ms"
}

corrupt-good() {
  _tc_apply_down_htb_netem "" "" corrupt 0.5%
  echo "Applied corrupt-good: 0.5% bit-level corruption"
}

corrupt-bad() {
  _tc_apply_down_htb_netem "" "" corrupt 5%
  echo "Applied corrupt-bad: 5% bit-level corruption"
}

reorder-good() {
  _tc_apply_down_htb_netem "" "" delay 20ms reorder 2% 50%
  echo "Applied reorder-good: 2% packet reordering (20ms base delay)"
}

reorder-bad() {
  _tc_apply_down_htb_netem "" "" delay 50ms reorder 10% 50%
  echo "Applied reorder-bad: 10% packet reordering (50ms base delay)"
}

duplicate-good() {
  _tc_apply_down_htb_netem "" "" duplicate 1%
  echo "Applied duplicate-good: 1% packet duplication"
}

duplicate-bad() {
  _tc_apply_down_htb_netem "" "" duplicate 5%
  echo "Applied duplicate-bad: 5% packet duplication"
}

# ---------------------------------------------------------------------------
# Packet Capture & Summary Shortcuts
# ---------------------------------------------------------------------------

cap-ingress() {
  local label="${1:+_$1}"
  local dir="$(_netem_project_dir)/sessions"
  mkdir -p "$dir"
  local out="$dir/ingress_$(date +%Y%m%d_%H%M%S)${label}.pcap"
  echo "Capturing download traffic on $(_netem_ifb) -> $out (Ctrl+C to stop)"
  sudo tcpdump -i "$(_netem_ifb)" -U -w "$out"
}

cap-egress() {
  local label="${1:+_$1}"
  local dir="$(_netem_project_dir)/sessions"
  mkdir -p "$dir"
  local out="$dir/egress_$(date +%Y%m%d_%H%M%S)${label}.pcap"
  echo "Capturing upload traffic on $(_netem_ap) -> $out (Ctrl+C to stop)"
  sudo tcpdump -i "$(_netem_ap)" -Q in -U -w "$out"
}

cap-combined() {
  local label="${1:+_$1}"
  local dir="$(_netem_project_dir)/sessions"
  mkdir -p "$dir"
  local out="$dir/combined_$(date +%Y%m%d_%H%M%S)${label}.pcap"
  echo "Capturing combined bidirectional traffic on $(_netem_ap) -> $out (Ctrl+C to stop)"
  sudo tcpdump -i "$(_netem_ap)" -U -w "$out"
}

# ---------------------------------------------------------------------------
# Intermittent Blackout / Drop Simulator (isolated nftables table)
# ---------------------------------------------------------------------------

blackout-clear() {
  sudo nft delete table inet netem_blackout 2>/dev/null || true
  echo "Blackout rules cleared — traffic restored."
}

blackout-now() {
  local drop_sec="${1:-5}"
  local ap
  ap="$(_netem_ap)"
  trap 'blackout-clear; trap - INT TERM' INT TERM
  sudo nft delete table inet netem_blackout 2>/dev/null || true
  sudo nft add table inet netem_blackout
  sudo nft add chain inet netem_blackout forward '{ type filter hook forward priority -10; policy accept; }'
  sudo nft add rule inet netem_blackout forward iifname "$ap" drop
  sudo nft add rule inet netem_blackout forward oifname "$ap" drop
  echo "BLACKOUT ACTIVE on $ap for ${drop_sec}s..."
  sleep "$drop_sec"
  blackout-clear
  trap - INT TERM
}

blackout-loop() {
  local drop_sec="${1:-5}"
  local interval_sec="${2:-30}"
  echo "Starting blackout loop: drop ${drop_sec}s every ${interval_sec}s (Ctrl+C to stop & restore)"
  trap 'blackout-clear; trap - INT TERM; return 0' INT TERM
  while true; do
    blackout-now "$drop_sec"
    echo "Online for ${interval_sec}s..."
    sleep "$interval_sec"
  done
}

# ---------------------------------------------------------------------------
# Transparent mitmproxy Helpers
# ---------------------------------------------------------------------------

mitm-start() {
  local ap port web_port
  ap="$(_netem_ap)"
  port="$(_netem_cfg mitm_port 8081)"
  web_port="$(_netem_cfg mitm_web_port 8082)"
  if ! command -v mitmweb >/dev/null 2>&1 && ! command -v mitmdump >/dev/null 2>&1; then
    echo "mitmproxy not installed. Install with: sudo apt install mitmproxy" >&2
    return 1
  fi
  sudo nft delete table ip netem_mitm 2>/dev/null || true
  sudo nft add table ip netem_mitm
  sudo nft add chain ip netem_mitm prerouting '{ type nat hook prerouting priority -100; policy accept; }'
  sudo nft add rule ip netem_mitm prerouting iifname "$ap" tcp dport '{ 80, 443 }' redirect to ":${port}"
  local bin="mitmweb"
  command -v mitmweb >/dev/null 2>&1 || bin="mitmdump"
  echo "Transparent $bin redirecting $ap TCP 80/443 -> :$port (Ctrl+C to stop)"
  trap 'mitm-stop; trap - INT TERM' INT TERM
  if [[ "$bin" == "mitmweb" ]]; then
    mitmweb --mode transparent --showhost --listen-host 0.0.0.0 --listen-port "$port" --web-host 0.0.0.0 --web-port "$web_port" --set web_open_browser=false
  else
    mitmdump --mode transparent --showhost --listen-host 0.0.0.0 --listen-port "$port"
  fi
  mitm-stop
  trap - INT TERM
}

mitm-stop() {
  sudo nft delete table ip netem_mitm 2>/dev/null || true
  pkill -f "mitm(web|dump) --mode transparent" 2>/dev/null || true
  echo "mitmproxy stopped and redirect rules removed."
}

mitm-status() {
  sudo nft list table ip netem_mitm 2>/dev/null || echo "mitmproxy redirect table not active."
  pgrep -af "mitm(web|dump) --mode transparent" || echo "No transparent mitmproxy process running."
}

pcap-summary() {
  local proj="$(_netem_project_dir)"
  local py="${proj}/.venv/bin/python3"
  [[ -x "$py" ]] || py="python3"
  "$py" "$proj/pcap_summary.py" "$@"
}

md-to-pdf() {
  local proj="$(_netem_project_dir)"
  local py="${proj}/.venv/bin/python3"
  [[ -x "$py" ]] || py="python3"
  "$py" "$proj/md_to_pdf.py" "$@"
}
