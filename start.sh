#!/usr/bin/env bash
# One command to run the AI Security Investigation Assistant Lab.
#
#   ./start.sh              run every attack in both modes (the matrix)
#   ./start.sh run 4        run one module   (add: --mode vulnerable  --trace)
#   ./start.sh capstone     single-control removal on the capstone
#   ./start.sh redteam      score the attack library (add: --check)
#   ./start.sh maestro      print the MAESTRO threat model report
#   ./start.sh test         run the test suite
#   ./start.sh site         serve the course site at http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
if [ ! -d .venv ]; then
  "$PY" -m venv .venv 2>/dev/null || {
    echo "Could not create a virtual environment."
    echo "On Debian/Ubuntu run: sudo apt update && sudo apt install -y python3-venv"
    exit 1
  }
fi
# shellcheck disable=SC1091
. .venv/bin/activate
pip install -q -r requirements.txt

cmd="${1:-matrix}"
[ "$#" -gt 0 ] && shift
case "$cmd" in
  test) python -m pytest -q ;;
  site) echo "Serving http://localhost:8000 (Ctrl+C to stop)"; python -m http.server 8000 --directory docs ;;
  *)    python -m inv.cli "$cmd" "$@" ;;
esac
