#!/usr/bin/env bash
# Roll back Tarcin Cloud binary/static assets (and optionally database) to the previous backup.
# Set RESTORE_DB=/var/backups/tarcin-cloud/tarcin-cloud-YYYYMMDDTHHMMSSZ.db.gz to restore DB too.
set -euo pipefail

INSTALL_DIR="/opt/tarcin-cloud"
DATA_DIR="/var/lib/tarcin-cloud"
BACKUP_DIR="/var/backups/tarcin-cloud"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo ./rollback.sh" >&2
  exit 1
fi

if [[ ! -f "${BACKUP_DIR}/tarcin-cloud.prev" ]]; then
  echo "No previous binary symlink found at ${BACKUP_DIR}/tarcin-cloud.prev" >&2
  exit 1
fi

echo "[1/4] Stopping tarcin-cloud.service..."
systemctl stop tarcin-cloud.service

echo "[2/4] Restoring previous release binary and static assets..."
install -m 0755 -o root -g root "${BACKUP_DIR}/tarcin-cloud.prev" "${INSTALL_DIR}/tarcin-cloud"
if [[ -f "${BACKUP_DIR}/static.prev.tar.gz" ]]; then
  rm -rf "${INSTALL_DIR}/static"
  tar -xzf "${BACKUP_DIR}/static.prev.tar.gz" -C "${INSTALL_DIR}"
fi

if [[ -n "${RESTORE_DB:-}" ]]; then
  echo "[3/4] Restoring database from ${RESTORE_DB}..."
  if [[ ! -f "${RESTORE_DB}" ]]; then
    echo "Backup file not found: ${RESTORE_DB}" >&2
    exit 1
  fi
  rm -f "${DATA_DIR}/tarcin-cloud.db-wal" "${DATA_DIR}/tarcin-cloud.db-shm"
  if [[ "${RESTORE_DB}" == *.gz ]]; then
    gunzip -c "${RESTORE_DB}" > "${DATA_DIR}/tarcin-cloud.db"
  else
    cp -a "${RESTORE_DB}" "${DATA_DIR}/tarcin-cloud.db"
  fi
  chown tarcin:tarcin "${DATA_DIR}/tarcin-cloud.db"
  chmod 0640 "${DATA_DIR}/tarcin-cloud.db"
else
  echo "[3/4] Leaving database intact (set RESTORE_DB=... to restore DB)."
fi

echo "[4/4] Starting tarcin-cloud.service and checking health..."
systemctl start tarcin-cloud.service
sleep 2
curl -fsS http://127.0.0.1:8090/healthz && echo
echo "Rollback complete. If reverting to the legacy Python portal, point Nginx upstream back to the Gunicorn port and reload Nginx."
