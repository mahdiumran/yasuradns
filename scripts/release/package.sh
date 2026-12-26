#!/usr/bin/env bash
# Package bin/dnsku with install.sh and its files, then sign the checksum list.
# Usage: package.sh VERSION KEY.pem OUTDIR   (run from anywhere, after the release build)
set -euo pipefail

die() { printf '[dnsku-release] ERROR: %s\n' "$*" >&2; exit 1; }
[ "$#" -eq 3 ] || die "usage: package.sh VERSION KEY.pem OUTDIR"
version="$1" key="$2"
[[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "versi harus X.Y.Z"
mkdir -p "$3"
out="$(cd "$3" && pwd)"
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

[ "$(bin/dnsku version)" = "dnsku ${version}" ] || die "bin/dnsku bukan versi ${version}; build dengan LDFLAGS rilis"
name="dnsku-v${version}-linux-amd64.tar.gz"
tar -czf "${out}/${name}" --owner=0 --group=0 --transform='s,^,dnsku/,' \
  LICENSE install.sh build-unbound.sh bin/dnsku docs/runbook.md engine nginx patches scripts/unbound systemd
cd "${out}"
sha256sum "${name}" > SHA256SUMS
openssl pkeyutl -sign -rawin -inkey "${key}" -in SHA256SUMS -out SHA256SUMS.sig
# The panel trusts only this committed key; a mismatch would publish an uninstallable release.
openssl pkeyutl -verify -rawin -pubin -inkey "${OLDPWD}/internal/update/release.pub" -in SHA256SUMS -sigfile SHA256SUMS.sig >/dev/null ||
  die "kunci privat tidak cocok dengan internal/update/release.pub"
printf '[dnsku-release] %s siap di %s\n' "${name}" "${out}"
