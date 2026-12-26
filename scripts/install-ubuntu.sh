#!/usr/bin/env bash
# Sentinel Installer for Ubuntu 22.04 / 24.04 / 26.04 (systemd, low-resource, secure defaults)
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo bash install-ubuntu.sh)." >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "ERROR: systemd is required on Ubuntu 22/24/26." >&2
  exit 1
fi

if [[ -f /etc/os-release ]]; then
  . /etc/os-release
  echo "Detected OS: ${PRETTY_NAME:-unknown}"
fi

INSTALL_DIR="/opt/sentinel"
DATA_DIR="/var/lib/sentinel"
ETC_DIR="/etc/sentinel"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# 1. Create unprivileged system user
if ! id -u sentinel >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin sentinel
fi

mkdir -p "${INSTALL_DIR}/web" "${DATA_DIR}" "${ETC_DIR}"

# 2. Install stripped static binaries
install -m 0755 "${ROOT_DIR}/bin/sentinel-core" /usr/local/bin/sentinel-core
install -m 0755 "${ROOT_DIR}/bin/sentinel-agent" /usr/local/bin/sentinel-agent

# 3. Copy web dashboard static assets (idempotent on re-install)
rm -rf "${INSTALL_DIR}/web/static"
cp -r "${ROOT_DIR}/web/static" "${INSTALL_DIR}/web/static"

# 4. Generate persistent environment file (secure defaults: LB off, Provider OOB off, TLS on, mTLS on)
ENV_FILE="${ETC_DIR}/core.env"
if [[ ! -f "${ENV_FILE}" ]]; then
  MASTER_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  ADMIN_TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat > "${ENV_FILE}" <<EOF
SENTINEL_DEV_MODE=false
SENTINEL_SIMULATION=false
SENTINEL_ENABLE_TLS=true
SENTINEL_ENABLE_MTLS=true
SENTINEL_LISTEN_ADDR=0.0.0.0:8090
SENTINEL_AGENT_LISTEN_ADDR=0.0.0.0:8443
SENTINEL_DATA_DIR=${DATA_DIR}
SENTINEL_MASTER_KEY=${MASTER_KEY}
SENTINEL_ADMIN_TOKEN=${ADMIN_TOKEN}
EOF
  chmod 0600 "${ENV_FILE}"
  chown root:sentinel "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"
fi

chown -R sentinel:sentinel "${DATA_DIR}" "${INSTALL_DIR}"
chmod 0700 "${DATA_DIR}"

# 5. Install hardened systemd unit
cat > /etc/systemd/system/sentinel-core.service <<EOF
[Unit]
Description=Sentinel Infrastructure Automation & Self-Healing Core
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sentinel
Group=sentinel
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=/usr/local/bin/sentinel-core
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${DATA_DIR}
MemoryMax=256M
CPUQuota=50%

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now sentinel-core.service

echo ""
echo "=============================================="
echo " Sentinel Core installed & started!"
echo " Panel URL : https://<SERVER-IP>:8090"
echo " Token file: ${ENV_FILE} (SENTINEL_ADMIN_TOKEN)"
echo " Status    : systemctl status sentinel-core"
echo " Logs      : journalctl -u sentinel-core -f"
echo "=============================================="
