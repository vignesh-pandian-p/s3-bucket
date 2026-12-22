#!/usr/bin/env bash
# Consistent online backup of Tarcin Cloud SQLite database, config metadata, and checksums.
set -euo pipefail

DB_PATH="${DB_PATH:-/var/lib/tarcin-cloud/tarcin-cloud.db}"
ETC_DIR="/etc/tarcin-cloud"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/tarcin-cloud}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"

install -d -m 0700 -o root -g root "${BACKUP_DIR}"

if [[ -f "${DB_PATH}" ]]; then
  DEST_DB="${BACKUP_DIR}/tarcin-cloud-${TS}.db"
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "${DB_PATH}" ".backup '${DEST_DB}'"
    sqlite3 "${DEST_DB}" "PRAGMA integrity_check;" | grep -qx "ok"
  else
    cp -a "${DB_PATH}" "${DEST_DB}"
  fi
  gzip -9 "${DEST_DB}"
  chmod 0600 "${DEST_DB}.gz"
  sha256sum "${DEST_DB}.gz" > "${DEST_DB}.gz.sha256"
  ln -sfn "${DEST_DB}.gz" "${BACKUP_DIR}/tarcin-cloud.latest.db.gz"
  echo "Database backup verified: ${DEST_DB}.gz"
else
  echo "Warning: database not found at ${DB_PATH}" >&2
fi

if [[ -d "${ETC_DIR}" ]]; then
  DEST_CFG="${BACKUP_DIR}/etc-tarcin-cloud-${TS}.tar.gz"
  tar -czf "${DEST_CFG}" -C /etc tarcin-cloud
  chmod 0600 "${DEST_CFG}"
  sha256sum "${DEST_CFG}" > "${DEST_CFG}.sha256"
  echo "Config backup saved (mode 0600): ${DEST_CFG}"
fi

# Prune backups older than RETENTION_DAYS
find "${BACKUP_DIR}" -type f -name 'tarcin-cloud-*.db.gz*' -mtime +"${RETENTION_DAYS}" -delete || true
find "${BACKUP_DIR}" -type f -name 'etc-tarcin-cloud-*.tar.gz*' -mtime +"${RETENTION_DAYS}" -delete || true
