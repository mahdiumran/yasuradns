#!/usr/bin/env bash
# Build and verify the pinned YasuraDNS Unbound engine from source.
# Usage: build-unbound.sh [--work DIR] [--out DIR] [--install]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/engine/unbound-version.env"
WORK_DIR="/tmp/yasuradns-unbound-build"
OUT_DIR=""
DO_INSTALL=0

usage() {
  printf 'usage: %s [--work DIR] [--out DIR] [--install]\n' "$0"
}

die() {
  printf '[yasuradns-build-unbound] ERROR: %s\n' "$*" >&2
  exit 1
}

log() {
  printf '[yasuradns-build-unbound] %s\n' "$*"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --work)
      [ "$#" -ge 2 ] || die "--work membutuhkan direktori"
      WORK_DIR="$2"
      shift 2
      ;;
    --out)
      [ "$#" -ge 2 ] || die "--out membutuhkan direktori"
      OUT_DIR="$2"
      shift 2
      ;;
    --install)
      DO_INSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "argumen tidak dikenal: $1"
      ;;
  esac
done

[ -f "${ENV_FILE}" ] || die "missing ${ENV_FILE}"
# shellcheck source=/dev/null
. "${ENV_FILE}"

: "${UNBOUND_VERSION:?UNBOUND_VERSION missing}"
: "${UNBOUND_URL:?UNBOUND_URL missing}"
: "${UNBOUND_SHA256:?UNBOUND_SHA256 missing}"
: "${FILTERDB_PATCH:?FILTERDB_PATCH missing}"
: "${BLOOMFILTER_PATCH:?BLOOMFILTER_PATCH missing}"

for tool in curl tar patch sha256sum make gcc g++ nproc; do
  command -v "$tool" >/dev/null 2>&1 || die "perangkat wajib tidak ditemukan: $tool"
done

FILTERDB_PATCH_PATH="${SCRIPT_DIR}/${FILTERDB_PATCH}"
BLOOMFILTER_PATCH_PATH="${SCRIPT_DIR}/${BLOOMFILTER_PATCH}"
[ -s "${FILTERDB_PATCH_PATH}" ] || die "patch filterdb tidak ditemukan: ${FILTERDB_PATCH_PATH}"
[ -s "${BLOOMFILTER_PATCH_PATH}" ] || die "patch bloomfilter tidak ditemukan: ${BLOOMFILTER_PATCH_PATH}"
[ -x "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" ] || [ -f "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" ] || \
  die "verify-engine.sh tidak ditemukan"

mkdir -p "${WORK_DIR}"
WORK_DIR="$(cd "${WORK_DIR}" && pwd)"
if [ -z "${OUT_DIR}" ]; then
  OUT_DIR="${WORK_DIR}/out"
fi
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

TARBALL="${WORK_DIR}/unbound-${UNBOUND_VERSION}.tar.gz"
if [ ! -f "${TARBALL}" ]; then
  log "mengunduh sumber Unbound ${UNBOUND_VERSION}"
  curl -fsSL "${UNBOUND_URL}" -o "${TARBALL}.part"
  mv -f "${TARBALL}.part" "${TARBALL}"
fi
log "memverifikasi SHA-256"
printf '%s  %s\n' "${UNBOUND_SHA256}" "${TARBALL}" | sha256sum -c - >/dev/null

srcroot="$(mktemp -d "${WORK_DIR}/src.XXXXXX")"
stage="$(mktemp -d "${WORK_DIR}/stage.XXXXXX")"
cleanup() {
  rm -rf -- "${srcroot}" "${stage}"
}
trap cleanup EXIT

tar -xzf "${TARBALL}" -C "${srcroot}"
SRC_DIR="${srcroot}/unbound-${UNBOUND_VERSION}"
[ -d "${SRC_DIR}" ] || die "direktori sumber hasil ekstrak tidak ditemukan"

log "menerapkan patch YasuraDNS"
(
  cd "${SRC_DIR}"
  patch -p1 --batch --forward < "${FILTERDB_PATCH_PATH}"
  patch -p1 --batch --forward < "${BLOOMFILTER_PATCH_PATH}"
)

log "configure Unbound ${UNBOUND_VERSION}"
(
  cd "${SRC_DIR}"
  ./configure --prefix=/usr/local --without-pythonmodule --without-pyunbound \
    --disable-flto --with-libevent=/usr --with-ssl=/usr > "${WORK_DIR}/configure.log" 2>&1
)
JOBS="$(nproc)"
log "build Unbound (${JOBS} jobs)"
( cd "${SRC_DIR}" && make -j"${JOBS}" > "${WORK_DIR}/make.log" 2>&1 )
( cd "${SRC_DIR}" && make install DESTDIR="${stage}" > "${WORK_DIR}/install.log" 2>&1 )

STAGE_PREFIX="${stage}/usr/local"
for bin in unbound unbound-checkconf unbound-control; do
  [ -x "${STAGE_PREFIX}/sbin/${bin}" ] || die "binary hasil build tidak ditemukan: ${bin}"
done

log "menjalankan smoke checkconf (filter-database + bloomfilter)"
bash "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" "${STAGE_PREFIX}"

for bin in unbound unbound-checkconf unbound-control; do
  install -m 0755 "${STAGE_PREFIX}/sbin/${bin}" "${OUT_DIR}/${bin}"
done
log "menjalankan verifikasi binary keluaran"
bash "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" "${OUT_DIR}"

if [ "${DO_INSTALL}" -eq 1 ]; then
  INSTALL_DIR="/usr/local/sbin"
  PREV_DIR="/usr/local/lib/yasuradns/unbound.prev"
  install -d -m 0755 "${INSTALL_DIR}" "${PREV_DIR}"
  for bin in unbound unbound-checkconf unbound-control; do
    if [ -f "${INSTALL_DIR}/${bin}" ]; then
      cp -a "${INSTALL_DIR}/${bin}" "${PREV_DIR}/${bin}"
    fi
  done
  for bin in unbound unbound-checkconf unbound-control; do
    tmp="${INSTALL_DIR}/.${bin}.new.$$"
    install -m 0755 "${OUT_DIR}/${bin}" "${tmp}"
    mv -f "${tmp}" "${INSTALL_DIR}/${bin}"
  done
  log "memverifikasi engine terpasang di ${INSTALL_DIR}"
  bash "${SCRIPT_DIR}/scripts/unbound/verify-engine.sh" /usr/local
  # install.sh rebuilds when this no longer matches the pin and patches.
  cat "${ENV_FILE}" "${FILTERDB_PATCH_PATH}" "${BLOOMFILTER_PATCH_PATH}" | sha256sum | cut -d' ' -f1 > /usr/local/lib/yasuradns/engine.sha256
  log "engine terpasang; salinan sebelumnya di ${PREV_DIR}"
fi

log "selesai: ${OUT_DIR}"
