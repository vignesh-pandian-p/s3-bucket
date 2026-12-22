#!/usr/bin/env bash
# Zero-surprise upgrade script for Tarcin Cloud (backs up binary & DB before swapping).
set -euo pipefail

INSTALL_DIR="/opt/tarcin-cloud"
BACKUP_DIR="/var/backups/tarcin-cloud"
BIN_SRC="${BIN_SRC:-./target/release/tarcin-cloud}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo ./upgrade.sh" >&2
  exit 1
fi
if [[ ! -x "${BIN_SRC}" ]]; then
  echo "Release binary not found at ${BIN_SRC}" >&2
  exit 1
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
echo "[1/5] Backing up database and current release..."
./backup.sh
if [[ -f "${INSTALL_DIR}/tarcin-cloud" ]]; then
  cp -a "${INSTALL_DIR}/tarcin-cloud" "${BACKUP_DIR}/tarcin-cloud-${TS}.bin"
  ln -sfn "${BACKUP_DIR}/tarcin-cloud-${TS}.bin" "${BACKUP_DIR}/tarcin-cloud.prev"
fi
if [[ -d "${INSTALL_DIR}/static" ]]; then
  tar -czf "${BACKUP_DIR}/static-${TS}.tar.gz" -C "${INSTALL_DIR}" static
  ln -sfn "${BACKUP_DIR}/static-${TS}.tar.gz" "${BACKUP_DIR}/static.prev.tar.gz"
fi

echo "[2/5] Installing new binary and static assets..."
install -m 0755 -o root -g root "${BIN_SRC}" "${INSTALL_DIR}/tarcin-cloud.new"
mv -f "${INSTALL_DIR}/tarcin-cloud.new" "${INSTALL_DIR}/tarcin-cloud"
cp -a ./static/. "${INSTALL_DIR}/static/"
chown -R root:root "${INSTALL_DIR}/static"
chmod -R a+rX "${INSTALL_DIR}/static"

echo "[3/5] Validating configuration..."
sudo -u tarcin env $(grep -v '^#' /etc/tarcin-cloud/tarcin-cloud.env | xargs) \
  "${INSTALL_DIR}/tarcin-cloud" check-config

echo "[4/5] Restarting tarcin-cloud.service..."
systemctl restart tarcin-cloud.service

echo "[5/5] Verifying health endpoints..."
for i in {1..10}; do
  if curl -fsS http://127.0.0.1:8090/healthz >/dev/null 2>&1; then
    curl -fsS http://127.0.0.1:8090/readyz && echo
    echo "Upgrade succeeded!"
    exit 0
  fi
  sleep 1
done

echo "Health check failed! Run ./rollback.sh to restore the previous binary." >&2
exit 1
