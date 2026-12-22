#!/usr/bin/env bash
# Safe side-by-side installer for Tarcin Cloud on Proxmox LXC CT 115 (Debian 13).
# Does NOT reinstall Garage, recreate CT 115, or overwrite the active Python portal.
set -euo pipefail

INSTALL_DIR="/opt/tarcin-cloud"
ETC_DIR="/etc/tarcin-cloud"
DATA_DIR="/var/lib/tarcin-cloud"
BACKUP_DIR="/var/backups/tarcin-cloud"
SERVICE_USER="tarcin"
LEGACY_DB="${LEGACY_DB:-}"
BIN_SRC="${BIN_SRC:-./target/release/tarcin-cloud}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo ./install.sh" >&2
  exit 1
fi

if [[ ! -x "${BIN_SRC}" ]]; then
  echo "Release binary not found at ${BIN_SRC}." >&2
  echo "Build first with: cargo build --release --locked" >&2
  exit 1
fi

echo "[1/7] Creating unprivileged service account (${SERVICE_USER})..."
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

echo "[2/7] Creating protected directories..."
install -d -m 0755 -o root -g root "${INSTALL_DIR}" "${INSTALL_DIR}/static"
install -d -m 0750 -o root -g "${SERVICE_USER}" "${ETC_DIR}"
install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${DATA_DIR}"
install -d -m 0700 -o root -g root "${BACKUP_DIR}"

echo "[3/7] Installing release binary and static assets..."
install -m 0755 -o root -g root "${BIN_SRC}" "${INSTALL_DIR}/tarcin-cloud"
cp -a ./static/. "${INSTALL_DIR}/static/"
chown -R root:root "${INSTALL_DIR}/static"
chmod -R a+rX "${INSTALL_DIR}/static"

echo "[4/7] Installing config & secret templates (preserving existing files)..."
if [[ ! -f "${ETC_DIR}/tarcin-cloud.toml" ]]; then
  install -m 0640 -o root -g "${SERVICE_USER}" ./config/tarcin-cloud.toml.example "${ETC_DIR}/tarcin-cloud.toml"
fi
if [[ ! -f "${ETC_DIR}/tarcin-cloud.env" ]]; then
  ENC_KEY="$(openssl rand -base64 32)"
  cat > "${ETC_DIR}/tarcin-cloud.env" <<EOF
TARCIN_CONFIG=${ETC_DIR}/tarcin-cloud.toml
TARCIN_ENCRYPTION_KEY=${ENC_KEY}
TARCIN_GARAGE_ADMIN_TOKEN=REPLACE_WITH_SCOPED_GARAGE_ADMIN_TOKEN
RUST_LOG=tarcin_cloud=info,tower_http=info,warn
EOF
  chown root:"${SERVICE_USER}" "${ETC_DIR}/tarcin-cloud.env"
  chmod 0640 "${ETC_DIR}/tarcin-cloud.env"
  echo "Generated ${ETC_DIR}/tarcin-cloud.env (mode 0640). Set TARCIN_GARAGE_ADMIN_TOKEN before switching traffic!"
fi

if [[ -n "${LEGACY_DB}" && -f "${LEGACY_DB}" ]]; then
  echo "[5/7] Backing up legacy SQLite DB before migration..."
  TS="$(date -u +%Y%m%dT%H%M%SZ)"
  sqlite3 "${LEGACY_DB}" ".backup '${BACKUP_DIR}/legacy-${TS}.db'" || cp -a "${LEGACY_DB}" "${BACKUP_DIR}/legacy-${TS}.db"
  chmod 0600 "${BACKUP_DIR}/legacy-${TS}.db"
  echo "Staging temporary copy readable by ${SERVICE_USER}..."
  STAGE_DB="${DATA_DIR}/.legacy-import-${TS}.db"
  cp -a "${BACKUP_DIR}/legacy-${TS}.db" "${STAGE_DB}"
  chown "${SERVICE_USER}:${SERVICE_USER}" "${STAGE_DB}"
  chmod 0600 "${STAGE_DB}"
  trap 'rm -f "${STAGE_DB}"' EXIT
  echo "Inspecting legacy schema..."
  sudo -u "${SERVICE_USER}" env $(grep -v '^#' "${ETC_DIR}/tarcin-cloud.env" | xargs) \
    "${INSTALL_DIR}/tarcin-cloud" inspect-legacy --source "${STAGE_DB}"
  echo "Running dry-run migration..."
  sudo -u "${SERVICE_USER}" env $(grep -v '^#' "${ETC_DIR}/tarcin-cloud.env" | xargs) \
    "${INSTALL_DIR}/tarcin-cloud" migrate-legacy --source "${STAGE_DB}" --dry-run
  echo "Applying migration to ${DATA_DIR}/tarcin-cloud.db..."
  sudo -u "${SERVICE_USER}" env $(grep -v '^#' "${ETC_DIR}/tarcin-cloud.env" | xargs) \
    "${INSTALL_DIR}/tarcin-cloud" migrate-legacy --source "${STAGE_DB}"
  rm -f "${STAGE_DB}"
else
  echo "[5/7] Skipping legacy migration (set LEGACY_DB=/path/to/old.db to import)."
fi

echo "[6/7] Installing systemd unit (bound to loopback 127.0.0.1:8090 by default)..."
install -m 0644 -o root -g root ./deploy/tarcin-cloud.service /etc/systemd/system/tarcin-cloud.service
systemctl daemon-reload
systemctl enable --now tarcin-cloud.service

echo "[7/7] Probing local health endpoint..."
sleep 2
curl -fsS http://127.0.0.1:8090/healthz && echo
curl -fsS http://127.0.0.1:8090/readyz && echo
echo
echo "Install complete! Tarcin Cloud is running side-by-side on 127.0.0.1:8090."
echo "Validate thoroughly before updating Nginx (/etc/nginx/sites-available/console.tarcin.in)."
