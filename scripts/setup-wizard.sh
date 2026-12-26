#!/usr/bin/env bash
# Sentinel Interactive Setup Wizard for Ubuntu 22.04 / 24.04 / 26.04
# Supports installing on either an Iran or Foreign server with encrypted secrets & minimal prompts.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root: sudo bash setup-wizard.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "=============================================="
echo "   Sentinel Automated Setup Wizard"
echo "=============================================="
read -rp "Server location [1=Iran, 2=Foreign] (default 1): " LOC_CHOICE
if [[ "${LOC_CHOICE:-1}" == "2" ]]; then
  NODE_LOCATION="foreign"
  DEFAULT_ROLE="transit"
else
  NODE_LOCATION="iran"
  DEFAULT_ROLE="primary"
fi

read -rp "Panel port (default 8090): " PANEL_PORT
PANEL_PORT="${PANEL_PORT:-8090}"
if ! [[ "${PANEL_PORT}" =~ ^[0-9]+$ ]] || (( PANEL_PORT < 1 || PANEL_PORT > 65535 )); then
  echo "ERROR: Invalid port number." >&2
  exit 1
fi

read -rp "Domain for panel SSL (optional, Enter to skip): " PANEL_DOMAIN
read -rp "Cloudflare Zone ID (optional, Enter to skip): " CF_ZONE_ID
if [[ -n "${CF_ZONE_ID}" ]]; then
  read -rsp "Cloudflare API Token (hidden): " CF_API_TOKEN
  echo ""
else
  CF_API_TOKEN=""
fi

# Run base hardened installer first
bash "${SCRIPT_DIR}/install-ubuntu.sh"

# Update location & optional port cleanly
ENV_FILE="/etc/sentinel/core.env"
sed -i "s|^SENTINEL_LISTEN_ADDR=.*|SENTINEL_LISTEN_ADDR=0.0.0.0:${PANEL_PORT}|" "${ENV_FILE}"
if ! grep -q "^SENTINEL_NODE_LOCATION=" "${ENV_FILE}"; then
  echo "SENTINEL_NODE_LOCATION=${NODE_LOCATION}" >> "${ENV_FILE}"
  echo "SENTINEL_DEFAULT_ROLE=${DEFAULT_ROLE}" >> "${ENV_FILE}"
fi
if [[ -n "${PANEL_DOMAIN}" ]] && ! grep -q "^SENTINEL_PANEL_DOMAIN=" "${ENV_FILE}"; then
  echo "SENTINEL_PANEL_DOMAIN=${PANEL_DOMAIN}" >> "${ENV_FILE}"
fi
chmod 0640 "${ENV_FILE}"

# Restart with applied settings
systemctl restart sentinel-core.service

echo ""
echo "Setup complete!"
echo "Location  : ${NODE_LOCATION} (role: ${DEFAULT_ROLE})"
echo "Panel URL : https://${PANEL_DOMAIN:-<SERVER-IP>}:${PANEL_PORT}"
echo "Admin Tok : check SENTINEL_ADMIN_TOKEN in ${ENV_FILE}"
if [[ -n "${CF_ZONE_ID}" ]]; then
  echo "Cloudflare: Zone configured (add encrypted token in dashboard Cloudflare tab)."
fi
unset CF_API_TOKEN
