#!/usr/bin/env bash
# Builds a static, reproducible x86-64 Linux zecnero-multisig for the offline key ceremony
# (Tails, or any x86-64 Linux: no shared library, no installation).
#
#   scripts/build-static-multisig.sh [REF]        (default HEAD)
#
# How:
#   - The source is `git archive` of REF, plus the vendored zcash_protocol that Cargo.toml's
#     [patch.crates-io] points at (../<dir>/vendor/zcash_protocol, read from REF: today
#     ../zecnerod-ws-a, later ../zecnerod) as `git archive` of ZECNEROD_REF in that repository
#     (default: its HEAD). Uncommitted changes are never built.
#   - It is built in a Rust Alpine (musl) image pinned by digest, for
#     x86_64-unknown-linux-musl with crt-static and relocation-model=static, so the result is
#     a non-PIE static executable (`ldd`: "not a dynamic executable"). Nothing is installed in
#     the container: the image already has gcc and musl-dev for the C parts (secp256k1, ring).
#   - Crates come from Cargo.lock (--locked); every path that could reach the binary (the
#     source, the cargo registry) is remapped for rustc and for the C compiler; the release
#     profile strips symbols; codegen-units=1 and -j4.
#
# Then it checks the result and fails on the first problem:
#   1. static: `ldd` prints "not a dynamic executable" and there is no DT_NEEDED;
#   2. no absolute build path (zecnero-infra check-no-build-paths.sh);
#   3. --version, and the Mainnet 2-of-3 of the shared ceremony vectors, in fresh debian:12
#      and ubuntu:24.04 containers with no network and nothing installed.
#
# Output in dist/zecnero-multisig-static-linux-x64/: zecnero-multisig, SHA256SUMS, BUILDINFO.
# REPRO=1 builds twice, in two fresh containers, and fails unless the two binaries are
# byte-identical.
#
# Environment: DOCKER (default docker), CHECK_PATHS (default: the zecnero-infra copy beside
# this repository), ZECNEROD_REF, OUT_DIR, JOBS (default 4), REPRO.
# Needs git, docker, python3 and a network connection (crates.io, Docker Hub).

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REF="${1:-HEAD}"
ZECNEROD_REF="${ZECNEROD_REF:-HEAD}"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/dist/zecnero-multisig-static-linux-x64}"
CHECK_PATHS="${CHECK_PATHS:-${REPO_ROOT}/../zecnero-infra/workflows/zecnerod/scripts/check-no-build-paths.sh}"
JOBS="${JOBS:-4}"
DOCKER="${DOCKER:-docker}"

# rustc 1.98.1, Alpine 3.22.6 (musl 1.2.5, GCC 14), with the x86_64-unknown-linux-musl target.
BUILD_IMAGE="rust:1.98.1-alpine3.22@sha256:a1796ca6fa216d6727b5f61c69e4c665b120b1a4dcb969639e2f25f1ed309456"
TEST_IMAGES=(debian:12 ubuntu:24.04)
# crates.io's registry directory name for cargo >= 1.85 (the hash of its index URL).
REGISTRY="/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f"

log() { printf '\n==> %s\n' "$*" >&2; }
die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

[ -f "${CHECK_PATHS}" ] || die "build-path checker not found at ${CHECK_PATHS}; set CHECK_PATHS"

COMMIT="$(git -C "${REPO_ROOT}" rev-parse --verify "${REF}^{commit}")"
# The repository the [patch] points at, e.g. "zecnerod-ws-a" for ../zecnerod-ws-a/vendor/zcash_protocol.
ZNAME="$(git -C "${REPO_ROOT}" show "${COMMIT}:Cargo.toml" |
  sed -n 's|^zcash_protocol = { path = "\.\./\([^/]*\)/vendor/zcash_protocol" }|\1|p')"
[ -n "${ZNAME}" ] || die "no ../<repo>/vendor/zcash_protocol patch in Cargo.toml at ${COMMIT}"
ZECNEROD_DIR="${ZECNEROD_DIR:-${REPO_ROOT}/../${ZNAME}}"
ZCOMMIT="$(git -C "${ZECNEROD_DIR}" rev-parse --verify "${ZECNEROD_REF}^{commit}")"
ZTREE="$(git -C "${ZECNEROD_DIR}" rev-parse "${ZCOMMIT}:vendor/zcash_protocol")"
SOURCE_DATE_EPOCH="$(git -C "${REPO_ROOT}" log -1 --pretty=%ct "${COMMIT}")"
VECTORS="$(git -C "${REPO_ROOT}" show "${COMMIT}:tests/vectors/ceremony-vectors.json")"

# Runs inside the container: fd 3 is the source tar stream, fd 4 takes the results.
read -r -d '' INNER <<EOF || true
set -eu
mkdir -p /src && cd /src && tar -xf - <&3
cd /src/zecnero-wallet
# rustc applies the last matching map, GCC the last given one: the general map goes first.
MAPS="--remap-path-prefix=/usr/local/cargo=cargo --remap-path-prefix=${REGISTRY}=crates --remap-path-prefix=/src/zecnero-wallet=zecnero-wallet --remap-path-prefix=/src/${ZNAME}=${ZNAME}"
CMAPS="-ffile-prefix-map=/usr/local/cargo/=cargo/ -ffile-prefix-map=${REGISTRY}/=crates/ -ffile-prefix-map=/src/=./"
export RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static \${MAPS}"
export CFLAGS_x86_64_unknown_linux_musl="-O2 \${CMAPS}"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export CARGO_INCREMENTAL=0
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}"
cargo build --release --locked -j "${JOBS}" --target x86_64-unknown-linux-musl --bin zecnero-multisig >&2
mkdir /out
cp target/x86_64-unknown-linux-musl/release/zecnero-multisig /out/
{ rustc -V; cargo -V; gcc --version | head -n1; echo "Alpine \$(cat /etc/alpine-release)"; } >/out/TOOLCHAIN
tar -C /out -cf - . >&4
EOF

build_once() {
  local out="$1"
  rm -rf "${out}"
  mkdir -p "${out}"
  log "building ${COMMIT} (zecnerod ${ZCOMMIT}) in ${BUILD_IMAGE}"
  {
    # One tar stream: the wallet at COMMIT and zecnerod's vendored zcash_protocol.
    local tmp
    tmp="$(mktemp -d)"
    git -C "${REPO_ROOT}" archive --format=tar --prefix=zecnero-wallet/ "${COMMIT}" >"${tmp}/w.tar"
    git -C "${ZECNEROD_DIR}" archive --format=tar --prefix="${ZNAME}/" "${ZCOMMIT}" vendor/zcash_protocol >"${tmp}/z.tar"
    python3 - "${tmp}/w.tar" "${tmp}/z.tar" <<'PY'
import sys, tarfile
out = tarfile.open(fileobj=sys.stdout.buffer, mode="w|")
for p in sys.argv[1:]:
    with tarfile.open(p) as t:
        for m in t:
            out.addfile(m, t.extractfile(m) if m.isfile() else None)
out.close()
PY
    rm -rf "${tmp}"
  } | "${DOCKER}" run --rm -i --cpus "${JOBS}" "${BUILD_IMAGE}" sh -c "exec 3<&0 4>&1 1>&2; ${INNER}" |
    tar -C "${out}" -xf -
  [ -x "${out}/zecnero-multisig" ] || die "the build produced no binary"
}

rm -rf "${OUT_DIR}"
build_once "${OUT_DIR}"
BIN="${OUT_DIR}/zecnero-multisig"

if [ "${REPRO:-0}" = 1 ]; then
  build_once "${OUT_DIR}.second"
  a="$(sha256sum "${BIN}" | cut -d' ' -f1)"
  b="$(sha256sum "${OUT_DIR}.second/zecnero-multisig" | cut -d' ' -f1)"
  log "reproducibility: first ${a}, second ${b}"
  cmp "${BIN}" "${OUT_DIR}.second/zecnero-multisig" || die "the two builds differ"
  rm -rf "${OUT_DIR}.second"
fi

# 1. Static.
log "linkage"
file "${BIN}" >&2 || true
ldd_out="$(ldd "${BIN}" 2>&1 || true)"
printf '%s\n' "${ldd_out}" >&2
printf '%s' "${ldd_out}" | grep -q "not a dynamic executable" || die "ldd does not say 'not a dynamic executable'"
if readelf -d "${BIN}" 2>/dev/null | grep -q NEEDED; then die "the binary has DT_NEEDED entries"; fi

# 2. No build paths.
log "build paths"
bash "${CHECK_PATHS}" "${BIN}"

# 3. Fresh distributions, no network. The Mainnet 2-of-3 of the vectors must come out.
PKS="$(printf '%s' "${VECTORS}" | python3 -c 'import json,sys; v=json.load(sys.stdin); print(",".join(c["mainnet"]["pubkey"] for c in v["cases"][:3]))')"
WANT="$(printf '%s' "${VECTORS}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["multisig_2_of_3"]["mainnet"]["address"])')"
TEST_DIGESTS=""
for image in "${TEST_IMAGES[@]}"; do
  log "fresh ${image}, no network"
  "${DOCKER}" pull -q "${image}" >/dev/null
  TEST_DIGESTS="${TEST_DIGESTS}$("${DOCKER}" image inspect "${image}" --format '{{index .RepoDigests 0}}')"$'\n'
  tar -C "${OUT_DIR}" -cf - zecnero-multisig |
    "${DOCKER}" run --rm -i --network none "${image}" sh -c "
      set -e
      . /etc/os-release; echo \"\$PRETTY_NAME\"
      mkdir /t && cd /t && tar -xf -
      ./zecnero-multisig --version
      ./zecnero-multisig --network mainnet redeem-script --m 2 --pubkeys ${PKS} | tee /t/o
      grep -q 'address:       ${WANT} ' /t/o
      echo 'vector address ok'
    " >&2
done

(cd "${OUT_DIR}" && sha256sum zecnero-multisig >SHA256SUMS)
{
  echo "zecnero-multisig $("${BIN}" --version | cut -d' ' -f2), static x86_64-unknown-linux-musl"
  echo "commit:          ${COMMIT}"
  echo "commit time:     ${SOURCE_DATE_EPOCH}"
  echo "zcash_protocol:  ../${ZNAME}/vendor/zcash_protocol at ${ZCOMMIT} (tree ${ZTREE})"
  echo "build image:     ${BUILD_IMAGE}"
  echo "toolchain:"
  sed 's/^/  /' "${OUT_DIR}/TOOLCHAIN"
  echo "tested on (no network):"
  printf '%s' "${TEST_DIGESTS}" | sed 's/^/  /'
  echo "sha256:"
  sed 's/^/  /' "${OUT_DIR}/SHA256SUMS"
} >"${OUT_DIR}/BUILDINFO"
rm -f "${OUT_DIR}/TOOLCHAIN"

log "done"
cat "${OUT_DIR}/BUILDINFO"
