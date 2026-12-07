#!/usr/bin/env bash
# Launch the Linux Network Emulator FastAPI Web UI.
# Usage:
#   ./launch_ui.sh                  # Runs with sudo (needed for tc & tcpdump)
#   ./launch_ui.sh --dry-run        # Preview locally without root or real interfaces
#   ./launch_ui.sh --port 9000      # Custom port

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PY="$PROJECT_DIR/.venv/bin/python3"

if [[ -x "$VENV_PY" ]]; then
  PYTHON="$VENV_PY"
else
  PYTHON="$(command -v python3)"
fi

DRY_RUN=false
for arg in "$@"; do
  if [[ "$arg" == "--dry-run" ]]; then
    DRY_RUN=true
  fi
done

PORT=$(python3 -c "import json; print(json.load(open('$PROJECT_DIR/config.json')).get('web_port', 8080))" 2>/dev/null || echo 8080)
HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
HOST_IP="${HOST_IP:-localhost}"

echo "Starting ChokePoint Web UI..."
echo "  Local URL: http://127.0.0.1:${PORT}"
echo "  LAN URL:   http://${HOST_IP}:${PORT}"
echo ""

if [[ "$DRY_RUN" == true || $EUID -eq 0 ]]; then
  exec "$PYTHON" -m netem_tool.web_app "$@"
else
  exec sudo -E "$PYTHON" -m netem_tool.web_app "$@"
fi
