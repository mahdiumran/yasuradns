#!/usr/bin/env bash
# YasuraDNS Control Plane (dnsku) — idempotent Debian 12 installer.
# Installs the web/helper units, helper token, nginx vhost templates and a SAN
# certificate. It never deletes /var/www/manage or enables the cutover vhost.
#
# Usage: install.sh [--dir ROOT]
#   --dir ROOT  staged install for tests: every write goes under ROOT, privileged
#               commands (useradd, systemctl, nginx, chown, apt) are only printed,
#               and the engine must already exist in ROOT/usr/local.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_SRC="${SCRIPT_DIR}/bin/dnsku"
DNsku_USER="dnsku"
DNsku_GROUP="unbound"
HELPER_GROUP="dnsku-helper" # helper socket + token; only the dnsku user is a member
ROOT=""
log() { printf '[dnsku-install] %s\n' "$*"; }
die() { printf '[dnsku-install] ERROR: %s\n' "$*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dir)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then die "--dir requires a directory"; fi
      mkdir -p -- "$2"
      ROOT="$(cd -- "$2" && pwd -P)"
      [ "${ROOT}" != "/" ] || die "--dir must not be /"
      shift 2
      ;;
    *) die "unknown argument: $1" ;;
  esac
done

# Privileged host commands: executed for real installs, only printed with --dir.
priv() {
  if [ -n "${ROOT}" ]; then log "skip (--dir): $*"; else "$@"; fi
}
# owned_install OWNER GROUP <install args...>; ownership is dropped with --dir.
owned_install() {
  local owner="$1" group="$2"
  shift 2
  if [ -n "${ROOT}" ]; then install "$@"; else install -o "${owner}" -g "${group}" "$@"; fi
}

CERT_DIR="${ROOT}/etc/nginx/ssl"
CERT_PATH="${CERT_DIR}/trustng.crt"
KEY_PATH="${CERT_DIR}/trustng.key"
TOKEN_PERSIST_DIR="${ROOT}/etc/dnsku"
TOKEN_PERSIST="${TOKEN_PERSIST_DIR}/helper.token"
TOKEN_RUNTIME_DIR="${ROOT}/run/dnsku"
TOKEN_RUNTIME="${TOKEN_RUNTIME_DIR}/helper.token"

[ -n "${ROOT}" ] || [ "$(id -u)" -eq 0 ] || die "install.sh must run as root"
[ -f "${BIN_SRC}" ] || die "missing ${BIN_SRC}; run 'make build' first"

# --- host packages: a fresh Debian 12 has no legacy panel to provide these ---
# iproute2: ss/ip (ports, TProxy); dns-root-data: initial DNSSEC trust anchor;
# fail2ban + python3-systemd, snmpd: panel features; sudo, sqlite3, dig: runbook and smoke check.
RUNTIME_PKGS="nginx openssl iproute2 nftables curl ca-certificates dns-root-data \
  fail2ban python3-systemd snmpd sudo sqlite3 bind9-dnsutils"
had_fail2ban=0; [ ! -e /etc/fail2ban ] || had_fail2ban=1
had_snmpd=0; [ ! -e /etc/snmp/snmpd.conf ] || had_snmpd=1
# Never prompts: keeps edited config files, no needrestart dialog, and waits for
# the package locks a new VPS holds while its automatic updates run.
apt_get() {
  DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -y -qq -o DPkg::Lock::Timeout=300 \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" </dev/null
}
# The lock timeout does not cover the package lists, so the update is retried.
apt_update() {
  local try
  for try in $(seq 12); do
    if apt_get update; then return 0; fi
    log "apt-get update failed (attempt ${try}/12)"
    [ "${try}" -eq 12 ] || sleep 10
  done
  return 1
}
apt_install() {
  [ -z "${ROOT}" ] || { log "skip (--dir): apt-get install $*"; return 0; }
  command -v apt-get >/dev/null 2>&1 || { log "apt-get unavailable; ensure installed: $*"; return 0; }
  [ -n "${APT_UPDATED:-}" ] || { apt_update || die "apt-get update failed"; APT_UPDATED=1; }
  apt_get install "$@" || die "package install failed: $*"
}
# shellcheck disable=SC2086
apt_install ${RUNTIME_PKGS}
command -v openssl >/dev/null 2>&1 || die "openssl is required"
# Only for packages this run brought in; an existing setup is left alone.
if [ -z "${ROOT}" ] && [ "${had_fail2ban}" -eq 0 ] && [ -d /etc/fail2ban/jail.d ]; then
  # Debian 12 has no /var/log/auth.log, so fail2ban cannot start with its default backend.
  printf '[sshd]\nbackend = systemd\n' > /etc/fail2ban/jail.d/dnsku-backend.conf
  chmod 0644 /etc/fail2ban/jail.d/dnsku-backend.conf
  systemctl restart fail2ban.service || log "fail2ban did not start; see journalctl -u fail2ban"
fi
if [ -z "${ROOT}" ] && [ "${had_snmpd}" -eq 0 ] && [ -e /etc/snmp/snmpd.conf ]; then
  systemctl disable --now snmpd.service || true # the panel enables it (Opsi -> SNMP)
fi

if ! getent group "${DNsku_GROUP}" >/dev/null 2>&1; then
  log "creating group ${DNsku_GROUP}"
  priv groupadd --system "${DNsku_GROUP}"
fi
if ! id -u "${DNsku_USER}" >/dev/null 2>&1; then
  log "creating user ${DNsku_USER}"
  priv useradd --system --gid "${DNsku_GROUP}" --home-dir /var/lib/dnsku \
    --shell /usr/sbin/nologin --no-create-home "${DNsku_USER}"
fi
if ! getent group "${HELPER_GROUP}" >/dev/null 2>&1; then
  log "creating group ${HELPER_GROUP}"
  priv groupadd --system "${HELPER_GROUP}"
fi
priv usermod -aG "${HELPER_GROUP}" "${DNsku_USER}"
# The query log below is owned by "unbound"; a source-built engine brings no user.
if ! id -u unbound >/dev/null 2>&1; then
  log "creating user unbound"
  priv useradd --system --gid "${DNsku_GROUP}" --home-dir /var/lib/unbound \
    --shell /usr/sbin/nologin --no-create-home unbound
fi

# Unbound writes the DNSSEC trust anchor and local root zone copies here.
owned_install unbound "${DNsku_GROUP}" -d -m 0755 "${ROOT}/var/lib/unbound"
# Fresh host only (existing files are kept): auto-trust-anchor-file must exist,
# and the patched Unbound exits at start without its filter-database, so seed an
# empty DJB CDB (256 empty slots) until the first blocklist update replaces it.
if [ ! -s "${ROOT}/var/lib/unbound/root.key" ] && [ -s /usr/share/dns/root.key ]; then
  owned_install unbound "${DNsku_GROUP}" -m 0644 /usr/share/dns/root.key "${ROOT}/var/lib/unbound/root.key"
fi
[ -d "${ROOT}/etc/unbound/db" ] || owned_install unbound "${DNsku_GROUP}" -d -m 0755 "${ROOT}/etc/unbound/db"
if [ ! -e "${ROOT}/etc/unbound/db/blacklist.db" ]; then
  log "seeding empty blacklist.db (run Update Blacklist after setup)"
  for _ in $(seq 256); do printf '\000\010\000\000\000\000\000\000'; done > "${ROOT}/etc/unbound/db/blacklist.db"
  chmod 0644 "${ROOT}/etc/unbound/db/blacklist.db"
  priv chown "unbound:${DNsku_GROUP}" "${ROOT}/etc/unbound/db/blacklist.db"
fi
# 0700: the group is "unbound", and the network-facing daemon must not read password
# hashes and TOTP data from the panel database.
owned_install "${DNsku_USER}" "${DNsku_GROUP}" -d -m 0700 "${ROOT}/var/lib/dnsku"
owned_install "${DNsku_USER}" "${DNsku_GROUP}" -d -m 0750 "${ROOT}/var/lib/dnsku/staging"
owned_install "${DNsku_USER}" "${DNsku_GROUP}" -d -m 0750 "${ROOT}/var/lib/dnsku/versions"
# The root helper starts first and would otherwise create a root-owned database.
[ -e "${ROOT}/var/lib/dnsku/dnsku.db" ] || owned_install "${DNsku_USER}" "${DNsku_GROUP}" -m 0640 /dev/null "${ROOT}/var/lib/dnsku/dnsku.db"
owned_install root "${HELPER_GROUP}" -d -m 0750 "${TOKEN_PERSIST_DIR}"
owned_install root "${HELPER_GROUP}" -d -m 0750 "${TOKEN_RUNTIME_DIR}"

if [ ! -s "${TOKEN_PERSIST}" ]; then
  log "generating helper token"
  (umask 027; openssl rand -hex 32 > "${TOKEN_PERSIST}")
  chmod 0640 "${TOKEN_PERSIST}"
fi
# Every run, so tokens from older installs (group "unbound") move to the helper group.
priv chown "root:${HELPER_GROUP}" "${TOKEN_PERSIST}"
owned_install root "${HELPER_GROUP}" -m 0640 "${TOKEN_PERSIST}" "${TOKEN_RUNTIME}"

install -d -m 0755 "${ROOT}/usr/local/sbin" "${ROOT}/usr/local/lib/dnsku"
install -m 0755 "${BIN_SRC}" "${ROOT}/usr/local/sbin/dnsku"

# --- patched Unbound engine: verify or build from pinned source ------------
verify_engine() {
  TMPDIR="${ROOT}/tmp" bash "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" "${ROOT}/usr/local"
}
[ -z "${ROOT}" ] || install -d "${ROOT}/tmp"
[ -f "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" ] || die "scripts/unbound/verify-engine.sh tidak ditemukan"
if verify_out="$(verify_engine 2>&1)"; then
  log "patched Unbound engine verified (filter-database + bloomfilter)"
else
  log "engine check: ${verify_out}"
  [ -z "${ROOT}" ] || die "Unbound in ${ROOT}/usr/local lacks the required filter-database/bloomfilter support (--dir never builds)"
  [ -f "${SCRIPT_DIR}/build-unbound.sh" ] || die "engine belum terpasang dan build-unbound.sh tidak ditemukan"
  log "building pinned Unbound engine from source"
  apt_install build-essential libevent-dev libssl-dev libexpat1-dev bison flex patch tar
  bash "${SCRIPT_DIR}/build-unbound.sh" --work /var/cache/dnsku/unbound-build --install
  verify_engine >/dev/null || die "patched Unbound verification failed"
fi

# The source-built tools look in /usr/local/etc/unbound; the panel writes /etc/unbound.
# (Dangling until the first Apply; an existing file from another setup is kept.)
if [ ! -e "${ROOT}/usr/local/etc/unbound/unbound.conf" ]; then
  install -d -m 0755 "${ROOT}/usr/local/etc/unbound"
  ln -sfn /etc/unbound/unbound.conf "${ROOT}/usr/local/etc/unbound/unbound.conf"
fi

[ -n "${ROOT}" ] || command -v nft >/dev/null 2>&1 || die "nft binary not found; it is required for the client ACL"

# --- Unbound unit: the source-built engine ships none -----------------------
# Waits for the first Apply in the panel to write unbound.conf (condition, not failure).
if [ ! -f "${ROOT}/etc/systemd/system/unbound.service" ] && [ ! -f "${ROOT}/lib/systemd/system/unbound.service" ]; then
  log "installing unbound.service for /usr/local/sbin/unbound"
  install -d -m 0755 "${ROOT}/etc/systemd/system"
  cat > "${ROOT}/etc/systemd/system/unbound.service" <<'UNIT'
[Unit]
Description=Unbound DNS resolver (YasuraDNS patched engine)
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/unbound/unbound.conf

[Service]
Type=simple
ExecStart=/usr/local/sbin/unbound -d -c /etc/unbound/unbound.conf
ExecReload=/bin/kill -HUP $MAINPID

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "${ROOT}/etc/systemd/system/unbound.service"
fi

# --- Unbound supervision drop-in -------------------------------------------
install -d -m 0755 "${ROOT}/etc/systemd/system/unbound.service.d"
install -m 0644 "${SCRIPT_DIR}/systemd/unbound-dnsku.conf" \
  "${ROOT}/etc/systemd/system/unbound.service.d/10-dnsku.conf"
# Opt-in query log (Opsi -> query streaming): Unbound runs as "unbound" and cannot create files in /var/log.
install -d -m 0755 "${ROOT}/var/log"
[ -e "${ROOT}/var/log/dnsku-queries.log" ] || owned_install unbound "${DNsku_GROUP}" -m 0640 /dev/null "${ROOT}/var/log/dnsku-queries.log"
install -m 0644 "${SCRIPT_DIR}/systemd/dnsku-tproxy-routing.service" \
  "${ROOT}/etc/systemd/system/dnsku-tproxy-routing.service"
# The TProxy routing oneshot is enabled/disabled by the helper together with
# the TProxy state; installation only places the unit file.

# --- TLS certificate: keep a valid SAN cert, otherwise upgrade in place -----
install -d -m 0755 "${CERT_DIR}"
primary_host="$(hostname -f 2>/dev/null || hostname)"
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
    (umask 077; openssl genrsa -out "${KEY_PATH}" 2048 >/dev/null 2>&1)
    chmod 0600 "${KEY_PATH}"
  fi
  san="DNS:${primary_host}"
  short_host="$(hostname -s 2>/dev/null || true)"
  if [ -n "${short_host}" ] && [ "${short_host}" != "${primary_host}" ]; then
    san="${san},DNS:${short_host}"
  fi
  while IFS= read -r addr; do
    [ -n "${addr}" ] || continue
    san="${san},IP:${addr}"
  done < <(ip -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | sort -u)
  san="${san},IP:127.0.0.1"
  log "generating self-signed SAN certificate for ${san}"
  openssl req -x509 -new -key "${KEY_PATH}" -out "${CERT_PATH}" -days 825 \
    -subj "/CN=${primary_host}" -addext "subjectAltName=${san}" >/dev/null 2>&1
  chmod 0644 "${CERT_PATH}"
fi
CERT_FP="$(openssl x509 -in "${CERT_PATH}" -noout -fingerprint -sha256 | cut -d= -f2)"

# --- systemd units ---------------------------------------------------------
install -m 0644 "${SCRIPT_DIR}/systemd/dnsku-helper.service" "${ROOT}/etc/systemd/system/dnsku-helper.service"
install -m 0644 "${SCRIPT_DIR}/systemd/dnsku.service" "${ROOT}/etc/systemd/system/dnsku.service"
install -m 0644 "${SCRIPT_DIR}/systemd/dnsku-metrics.service" "${ROOT}/etc/systemd/system/dnsku-metrics.service"
install -m 0644 "${SCRIPT_DIR}/systemd/dnsku-metrics.timer" "${ROOT}/etc/systemd/system/dnsku-metrics.timer"
install -m 0644 "${SCRIPT_DIR}/systemd/dnsku-update@.service" "${ROOT}/etc/systemd/system/dnsku-update@.service"
install -D -m 0644 "${SCRIPT_DIR}/docs/runbook.md" "${ROOT}/usr/local/share/doc/dnsku/runbook.md"
if [ -n "${ROOT}" ] || command -v systemctl >/dev/null 2>&1; then
  priv systemctl daemon-reload
  priv systemctl enable dnsku-helper.service dnsku.service
  if [ -n "${ROOT}" ] || systemctl list-unit-files unbound.service >/dev/null 2>&1; then
    priv systemctl enable unbound.service || true
  fi
  if [ -n "${ROOT}" ] || systemctl list-unit-files nftables.service >/dev/null 2>&1 || \
     [ -f /lib/systemd/system/nftables.service ] || \
     [ -f /usr/lib/systemd/system/nftables.service ]; then
    priv systemctl enable nftables.service
    priv systemctl start nftables.service || true
  else
    log "nftables.service not found; client ACL rules must be loaded by helper"
  fi
  # Restart both so upgrades pick up the new binary/token. Helper first.
  priv systemctl restart dnsku-helper.service
  priv systemctl restart dnsku.service
  # Per-minute metrics sampler; needs the helper socket, which is up by now.
  priv systemctl enable --now dnsku-metrics.timer
else
  log "systemctl not found; units installed but not started"
fi

# --- nginx vhost templates (not enabled by default) ------------------------
SITES="${ROOT}/etc/nginx/sites-available"
install -d -m 0755 "${SITES}" "${ROOT}/etc/nginx/sites-enabled"
# Keep a web port changed from the panel (Keamanan -> Port) across re-installs.
web_port=$(sed -n 's/^[[:space:]]*listen \([0-9]\{1,5\}\) ssl;.*/\1/p' "${SITES}/dnsku" 2>/dev/null | head -n1 || true)  # absent on a fresh host
web_port=${web_port:-40443}
# render_vhost PORT DEST: hand edits are backed up first.
render_vhost() {
  local tmp
  tmp="$(mktemp "${SITES}/.dnsku.XXXXXX")"
  sed "s/listen 40443 ssl;/listen $1 ssl;/; s/listen \[::\]:40443 ssl;/listen [::]:$1 ssl;/" \
    "${SCRIPT_DIR}/nginx/dnsku.conf" > "${tmp}"
  if [ -f "$2" ] && ! cmp -s "${tmp}" "$2"; then
    cp -a "$2" "$2.bak.${STAMP}"
    log "previous vhost saved as $2.bak.${STAMP}"
  fi
  chmod 0644 "${tmp}"
  mv -f "${tmp}" "$2"
}
render_vhost "${web_port}" "${SITES}/dnsku"
render_vhost 40444 "${SITES}/dnsku-staging"
if [ -n "${ROOT}" ] || command -v nginx >/dev/null 2>&1; then
  priv nginx -t
  priv systemctl enable --now nginx.service || log "nginx did not start; see journalctl -u nginx"
else
  log "nginx not found; skipping nginx -t"
fi

log "units installed: dnsku-helper.service, dnsku.service, dnsku-metrics.timer (enabled)"
log "nginx templates: ${SITES}/dnsku and dnsku-staging (:40444)"
log "cutover vhost is NOT enabled by default; see docs/runbook.md"
log "web URL after cutover: https://${primary_host}:${web_port}/"
log "staging URL after enabling: https://${primary_host}:40444/"
log "TLS SHA-256 fingerprint: ${CERT_FP}"
log "create or recover the first superuser: 'sudo -u dnsku dnsku admin set-password --username admin'"
log "migrate the legacy panel: 'sudo dnsku migrate --dry-run' (report only), then 'sudo dnsku migrate' (or --yes); /var/www/manage is left in place"
