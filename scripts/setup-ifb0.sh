#!/usr/bin/env bash
# Initialize the IFB virtual interface and mirror WAN ingress traffic to it
# so download traffic can be shaped with tc (HTB + netem) and captured with tcpdump.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIG_FILE="${NETEM_CONFIG:-$PROJECT_DIR/config.json}"

read_cfg() {
  local key="$1"
  local fallback="$2"
  if [[ -f "$CONFIG_FILE" ]] && command -v python3 >/dev/null 2>&1; then
    python3 -c "import json; d=json.load(open('$CONFIG_FILE')); print(d.get('$key', '$fallback'))" 2>/dev/null || echo "$fallback"
  else
    echo "$fallback"
  fi
}

WAN_IFACE="${1:-$(read_cfg wan_interface eth0)}"
IFB_IFACE="${2:-$(read_cfg ifb_interface ifb0)}"

if [[ $EUID -ne 0 ]]; then
  echo "Error: setup-ifb0.sh must be run as root (use sudo)." >&2
  exit 1
fi

if ! ip link show "$WAN_IFACE" >/dev/null 2>&1; then
  echo "Error: WAN interface '$WAN_IFACE' not found." >&2
  exit 1
fi

# Load ifb kernel module and create interface if missing
modprobe ifb numifbs=1
if ! ip link show "$IFB_IFACE" >/dev/null 2>&1; then
  ip link add "$IFB_IFACE" type ifb
fi
ip link set dev "$IFB_IFACE" up

# Recreate ingress qdisc and mirror filter cleanly
tc qdisc del dev "$WAN_IFACE" ingress 2>/dev/null || true
tc qdisc add dev "$WAN_IFACE" handle ffff: ingress
tc filter add dev "$WAN_IFACE" parent ffff: protocol all u32 match u32 0 0 \
  action mirred egress redirect dev "$IFB_IFACE"

echo "IFB mirroring active: $WAN_IFACE (ingress) -> $IFB_IFACE"
