#!/usr/bin/env bash
# TRUST-NG Control Plane (dnsku) — idempotent Debian 12 installer.
# Installs the web/helper units, helper token, nginx vhost templates and a SAN
# certificate. It never deletes /var/www/manage or enables the cutover vhost.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_SRC="${SCRIPT_DIR}/bin/dnsku"
DNsku_USER="dnsku"
DNsku_GROUP="unbound"
CERT_DIR="/etc/nginx/ssl"
CERT_PATH="${CERT_DIR}/trustng.crt"
KEY_PATH="${CERT_DIR}/trustng.key"
TOKEN_PERSIST_DIR="/etc/dnsku"
TOKEN_PERSIST="${TOKEN_PERSIST_DIR}/helper.token"
TOKEN_RUNTIME_DIR="/run/dnsku"
TOKEN_RUNTIME="${TOKEN_RUNTIME_DIR}/helper.token"

log() { printf '[dnsku-install] %s\n' "$*"; }
die() { printf '[dnsku-install] ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "install.sh must run as root"
[ -f "${BIN_SRC}" ] || die "missing ${BIN_SRC}; run 'make build' first"
command -v openssl >/dev/null 2>&1 || die "openssl is required"

if ! getent group "${DNsku_GROUP}" >/dev/null 2>&1; then
  log "creating group ${DNsku_GROUP}"
  groupadd --system "${DNsku_GROUP}"
fi
if ! id -u "${DNsku_USER}" >/dev/null 2>&1; then
  log "creating user ${DNsku_USER}"
  useradd --system --gid "${DNsku_GROUP}" --home-dir /var/lib/dnsku \
    --shell /usr/sbin/nologin --no-create-home "${DNsku_USER}"
fi

install -d -m 0750 -o "${DNsku_USER}" -g "${DNsku_GROUP}" /var/lib/dnsku
install -d -m 0750 -o "${DNsku_USER}" -g "${DNsku_GROUP}" /var/lib/dnsku/staging
install -d -m 0750 -o "${DNsku_USER}" -g "${DNsku_GROUP}" /var/lib/dnsku/versions
install -d -m 0750 -o root -g "${DNsku_GROUP}" "${TOKEN_PERSIST_DIR}"
install -d -m 0750 -o root -g "${DNsku_GROUP}" "${TOKEN_RUNTIME_DIR}"

if [ ! -s "${TOKEN_PERSIST}" ]; then
  log "generating helper token"
  umask 027
  openssl rand -hex 32 > "${TOKEN_PERSIST}"
  chown root:${DNsku_GROUP} "${TOKEN_PERSIST}"
  chmod 0640 "${TOKEN_PERSIST}"
fi
install -m 0640 -o root -g "${DNsku_GROUP}" "${TOKEN_PERSIST}" "${TOKEN_RUNTIME}"

install -d -m 0755 /usr/local/sbin
install -m 0755 "${BIN_SRC}" /usr/local/sbin/dnsku

# --- patched Unbound engine: verify or build from pinned source ------------
if [ -f "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" ] && \
   bash "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" /usr/local >/dev/null 2>&1; then
  log "patched Unbound engine verified (filter-database + bloomfilter)"
else
  [ -f "${SCRIPT_DIR}/build-unbound.sh" ] || die "engine belum terpasang dan build-unbound.sh tidak ditemukan"
  log "building pinned Unbound engine from source"
  bash "${SCRIPT_DIR}/build-unbound.sh" --install
  bash "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" /usr/local >/dev/null || \
    die "patched Unbound verification failed"
fi

# --- Unbound supervision drop-in -------------------------------------------
install -d -m 0755 /etc/systemd/system/unbound.service.d
install -m 0644 "${SCRIPT_DIR}/systemd/unbound-dnsku.conf" \
  /etc/systemd/system/unbound.service.d/10-dnsku.conf

# --- TLS certificate: keep a valid SAN cert, otherwise upgrade in place -----
install -d -m 0755 "${CERT_DIR}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
need_cert=0
if [ ! -s "${CERT_PATH}" ] || [ ! -s "${KEY_PATH}" ]; then
  need_cert=1
else
  san_ext="$(openssl x509 -in "${CERT_PATH}" -noout -ext subjectAltName 2>/dev/null || true)"
  if ! printf '%s' "${san_ext}" | grep -Eq 'DNS:|IP Address:'; then
    log "existing certificate has no SAN extension; upgrading in place"
    cp -a "${CERT_PATH}" "${CERT_PATH}.bak.${STAMP}"
    cp -a "${KEY_PATH}" "${KEY_PATH}.bak.${STAMP}"
    need_cert=1
  else
    log "keeping existing SAN certificate ${CERT_PATH}"
  fi
fi

if [ "${need_cert}" -eq 1 ]; then
  if [ -s "${CERT_PATH}" ] && [ ! -f "${CERT_PATH}.bak.${STAMP}" ]; then
    cp -a "${CERT_PATH}" "${CERT_PATH}.bak.${STAMP}"
  fi
  if [ -s "${KEY_PATH}" ] && [ ! -f "${KEY_PATH}.bak.${STAMP}" ]; then
    cp -a "${KEY_PATH}" "${KEY_PATH}.bak.${STAMP}"
  fi
  if [ ! -s "${KEY_PATH}" ]; then
    umask 077
    openssl genrsa -out "${KEY_PATH}" 2048 >/dev/null 2>&1
    chmod 0600 "${KEY_PATH}"
  fi
  primary_host="$(hostname -f 2>/dev/null || hostname)"
  san="DNS:${primary_host}"
  short_host="$(hostname -s 2>/dev/null || true)"
  if [ -n "${short_host}" ] && [ "${short_host}" != "${primary_host}" ]; then
    san="${san},DNS:${short_host}"
  fi
  while IFS= read -r addr; do
    [ -n "${addr}" ] || continue
    case "${addr}" in
      *:*) san="${san},IP:::${addr}" ;;
      *)   san="${san},IP:${addr}" ;;
    esac
  done < <(ip -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | sort -u)
  san="${san},IP:127.0.0.1"
  log "generating self-signed SAN certificate for ${san}"
  openssl req -x509 -new -key "${KEY_PATH}" -out "${CERT_PATH}" -days 825 \
    -subj "/CN=${primary_host}" -addext "subjectAltName=${san}" >/dev/null 2>&1
  chmod 0644 "${CERT_PATH}"
fi
CERT_FP="$(openssl x509 -in "${CERT_PATH}" -noout -fingerprint -sha256 | cut -d= -f2)"

# --- systemd units ---------------------------------------------------------
install -m 0644 "${SCRIPT_DIR}/systemd/dnsku-helper.service" /etc/systemd/system/dnsku-helper.service
install -m 0644 "${SCRIPT_DIR}/systemd/dnsku.service" /etc/systemd/system/dnsku.service
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable dnsku-helper.service dnsku.service
  if systemctl list-unit-files unbound.service >/dev/null 2>&1; then
    systemctl enable unbound.service || true
  fi
  # Restart both so upgrades pick up the new binary/token. Helper first.
  systemctl restart dnsku-helper.service
  systemctl restart dnsku.service
else
  log "systemctl not found; units installed but not started"
fi

# --- nginx vhost templates (not enabled by default) ------------------------
install -d -m 0755 /etc/nginx/sites-available /etc/nginx/sites-enabled
install -m 0644 "${SCRIPT_DIR}/nginx/dnsku.conf" /etc/nginx/sites-available/dnsku
sed 's/listen 40443 ssl;/listen 40444 ssl;/; s/listen \[::\]:40443 ssl;/listen [::]:40444 ssl;/' \
  "${SCRIPT_DIR}/nginx/dnsku.conf" > /etc/nginx/sites-available/dnsku-staging
if command -v nginx >/dev/null 2>&1; then
  nginx -t
else
  log "nginx not found; skipping nginx -t"
fi

log "units installed: dnsku-helper.service, dnsku.service (enabled)"
log "nginx templates: /etc/nginx/sites-available/dnsku and dnsku-staging (:40444)"
log "cutover vhost is NOT enabled by default; see docs/runbook.md"
log "web URL after cutover: https://${primary_host}:40443/"
log "staging URL after enabling: https://${primary_host}:40444/"
log "TLS SHA-256 fingerprint: ${CERT_FP}"
