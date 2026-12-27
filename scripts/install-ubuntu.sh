#!/usr/bin/env bash
# Rahban (Sentinel) Lightweight Installer for Ubuntu 22.04 / 24.04 / 26.04
# Features: zero-CGO static binaries, low RAM/CPU limits, read-only auto-discovery of existing tunnels,
# optional reversible BBR/packet optimization (--apply-bbr), safe idempotent re-install.
set -euo pipefail

APPLY_BBR=false
for arg in "$@"; do
  case "${arg}" in
    --apply-bbr) APPLY_BBR=true ;;
    -h|--help)
      echo "Usage: sudo bash install-ubuntu.sh [--apply-bbr]"
      echo "  --apply-bbr   Optional: write /etc/sysctl.d/99-rahban-tunnel.conf (BBR + fq + safe buffers)"
      exit 0
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo bash install-ubuntu.sh)." >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "ERROR: systemd is required on Ubuntu 22/24/26." >&2
  exit 1
fi

if [[ -f /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "Detected OS: ${PRETTY_NAME:-unknown}"
fi

INSTALL_DIR="/opt/sentinel"
DATA_DIR="/var/lib/sentinel"
ETC_DIR="/etc/sentinel"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ ! -f "${ROOT_DIR}/bin/sentinel-core" ]]; then
  echo "ERROR: Missing ${ROOT_DIR}/bin/sentinel-core binary." >&2
  exit 1
fi

# 1. Read-only pre-install scan of existing tunnels & services (never modifies existing configs)
echo "Scanning existing tunnels & services (read-only)..."
if command -v ip >/dev/null 2>&1; then
  FOUND_IFACES="$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep -E '^(wg|wgg|gre|erspan|ipip|vxlan|tun|tap|ipx|stls|hy|hysteria|bh-|rh-|xray-rev|pengu)' | grep -vE '^(gre0|gretap0|erspan0|tunl0|sit0|ip6tnl0|ip6gre0)$' || true)"
  if [[ -n "${FOUND_IFACES}" ]]; then
    echo "  Interfaces detected: $(echo "${FOUND_IFACES}" | tr '\n' ' ')"
  else
    echo "  Interfaces detected: none"
  fi
fi
FOUND_SVCS="$(systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}' | grep -E '^(xray-rev|wg-quick@|openvpn|backhaul|bh-|rathole|rh-|gost|tuic|shadowtls|paqet|hysteria|waterwall|chisel|frp|autossh|pengu)' || true)"
if [[ -n "${FOUND_SVCS}" ]]; then
  echo "  Services detected  : $(echo "${FOUND_SVCS}" | tr '\n' ' ')"
else
  echo "  Services detected  : none"
fi

# 2. Create unprivileged system user
if ! id -u sentinel >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin sentinel
fi

mkdir -p "${INSTALL_DIR}/web" "${DATA_DIR}" "${ETC_DIR}"

# 3. Install stripped static binaries (gracefully stop running service first to avoid ETXTBSY)
if systemctl is-active --quiet sentinel-core.service 2>/dev/null; then
  systemctl stop sentinel-core.service || true
fi
install -m 0755 "${ROOT_DIR}/bin/sentinel-core" /usr/local/bin/sentinel-core
if [[ -f "${ROOT_DIR}/bin/sentinel-agent" ]]; then
  install -m 0755 "${ROOT_DIR}/bin/sentinel-agent" /usr/local/bin/sentinel-agent
fi

# 4. Copy web dashboard static assets (idempotent on re-install)
if [[ -d "${ROOT_DIR}/web/static" ]]; then
  rm -rf "${INSTALL_DIR}/web/static"
  cp -r "${ROOT_DIR}/web/static" "${INSTALL_DIR}/web/static"
fi

# 5. Generate persistent environment file (secure defaults: LB off, Provider OOB off, TLS on, mTLS on)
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
GOMEMLIMIT=128MiB
GOGC=50
EOF
  chown root:sentinel "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"
fi

chown -R sentinel:sentinel "${DATA_DIR}" "${INSTALL_DIR}"
chmod 0700 "${DATA_DIR}"

# 6. Optional safe & reversible BBR + packet tuning (ONLY when --apply-bbr is passed)
if [[ "${APPLY_BBR}" == "true" ]]; then
  SYSCTL_FILE="/etc/sysctl.d/99-rahban-tunnel.conf"
  cat > "${SYSCTL_FILE}" <<'EOF'
# Managed by Rahban (profile: balanced) - safe reversible tuning
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fastopen = 3
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.netdev_max_backlog = 8192
net.core.somaxconn = 4096
EOF
  sysctl -p "${SYSCTL_FILE}" >/dev/null 2>&1 && echo "Applied safe BBR & packet tuning (${SYSCTL_FILE})." || echo "WARN: BBR sysctl reload returned non-zero (check kernel support)."
fi

# 7. Install hardened, ultra-lightweight systemd unit
cat > /etc/systemd/system/sentinel-core.service <<EOF
[Unit]
Description=Rahban (Sentinel) Infrastructure Automation & Self-Healing Core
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
RestartSec=3
OOMScoreAdjust=-200
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${DATA_DIR}
MemoryMax=192M
CPUQuota=40%

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now sentinel-core.service

sleep 1
HEALTH="$(curl -sk https://127.0.0.1:8090/api/v1/health 2>/dev/null || echo 'starting')"

echo ""
echo "=============================================="
echo " Rahban (Sentinel) Core installed & started!"
echo " Health    : ${HEALTH}"
echo " Panel URL : https://<SERVER-IP>:8090"
echo " Token file: ${ENV_FILE} (SENTINEL_ADMIN_TOKEN)"
echo " Status    : systemctl status sentinel-core"
echo " Logs      : journalctl -u sentinel-core -f"
echo "=============================================="
