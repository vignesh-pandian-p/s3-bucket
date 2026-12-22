#!/usr/bin/env bash
# Read-only inspection script for CT 115 legacy Python/Gunicorn/SQLite portal.
set -euo pipefail

echo "=== Tarcin Cloud Legacy Portal Discovery (CT 115) ==="
echo "Host: $(hostname) | IP: $(hostname -I || true)"
echo
echo "--- Running Gunicorn/Python portal services ---"
systemctl list-units --type=service --all | grep -Ei 'tarcin|s3|garage|gunicorn|portal|console' || true
echo
echo "--- Listening loopback ports ---"
ss -tlnp || netstat -tlnp || true
echo
echo "--- Existing Garage version & health check (no admin token printed) ---"
GARAGE_BIN="$(command -v garage || echo /usr/local/bin/garage)"
if [[ -x "${GARAGE_BIN}" ]]; then
  "${GARAGE_BIN}" --version || true
else
  echo "garage binary not found in PATH or /usr/local/bin/garage"
fi
echo
echo "--- Candidate SQLite databases ---"
find /opt /srv /var/lib -maxdepth 4 \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \) -ls 2>/dev/null || true
echo
if [[ -n "${1:-}" && -f "${1:-}" ]]; then
  echo "--- Schema inspection of $1 (read-only) ---"
  /opt/tarcin-cloud/tarcin-cloud inspect-legacy --source "$1" || sqlite3 -readonly "$1" ".tables"
fi
