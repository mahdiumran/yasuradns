#!/usr/bin/env bash
# Verify a candidate patched Unbound binary set (YasuraDNS engine).
# Usage: verify-engine.sh <prefix>
# Prints "ok ..." on success, "error ..." on failure; exits non-zero on failure.
set -euo pipefail

usage() {
  printf 'usage: %s <prefix>\n' "$0" >&2
}

die_usage() {
  printf 'error usage: %s\n' "$*" >&2
  exit 2
}

if [ "$#" -ne 1 ]; then
  usage
  exit 2
fi

prefix="${1:?prefix required}"
[ -d "${prefix}" ] || die_usage "prefix directory not found: ${prefix}"

find_bin() {
  local name="$1" candidate
  for candidate in "${prefix}/${name}" "${prefix}/sbin/${name}" "${prefix}/bin/${name}"; do
    if [ -x "${candidate}" ]; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  return 1
}

fail() {
  printf 'error %s\n' "$*"
  exit 1
}

unbound_bin="$(find_bin unbound)" || fail "missing executable: unbound in ${prefix}"
checkconf_bin="$(find_bin unbound-checkconf)" || fail "missing executable: unbound-checkconf in ${prefix}"
control_bin="$(find_bin unbound-control)" || fail "missing executable: unbound-control in ${prefix}"
[ -x "${control_bin}" ] || fail "unbound-control not executable: ${control_bin}"

version_line="$("${unbound_bin}" -V 2>&1 | sed -n '1p' || true)"
case "${version_line}" in
  "Version 1.26"|"Version 1.26."*) ;;
  *) fail "unexpected Unbound version: ${version_line:-<empty>} (required 1.26.x)" ;;
esac

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/yasuradns-verify-engine.XXXXXX")"
trap 'rm -rf "${tmpdir}"' EXIT
conf="${tmpdir}/verify.conf"
cat > "${conf}" <<CONF
server:
    interface: 127.0.0.1
    port: 15353
    do-ip6: no
    username: ""
    directory: "${tmpdir}"
    chroot: ""
    pidfile: "${tmpdir}/unbound.pid"
    logfile: ""
    use-syslog: no
    module-config: "iterator"
    filter-database: "${tmpdir}/blacklist.db"
    bloomfilter-size: 1k
    bloomfilter-interval: 86400
    bloomfilter-threshold: 200
    bloomfilter-ratelimit: 1000
    local-zone: "example.invalid." bloomfilter
remote-control:
    control-enable: yes
    control-interface: "${tmpdir}/control.sock"
    control-use-cert: no
CONF

if ! checkconf_out="$("${checkconf_bin}" "${conf}" 2>&1)"; then
  printf 'error unbound-checkconf rejected filter-database/bloomfilter directives: %s\n' "${checkconf_out}"
  exit 1
fi

# The patched parser must accept the bloomfilter local-zone type as well.
sed '/bloomfilter$/d' "${conf}" > "${tmpdir}/verify-filterdb.conf"
if ! "${checkconf_bin}" "${tmpdir}/verify-filterdb.conf" >/dev/null 2>&1; then
  fail "unbound-checkconf rejected filter-database without local-zone bloomfilter"
fi

printf 'ok version=%s filter_database=yes bloomfilter=yes local_zone_bloomfilter=yes\n' "${version_line#Version }"
