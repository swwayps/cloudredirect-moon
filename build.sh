#!/usr/bin/env bash
# Reproducibly build the x86-64 hook and its provider-management CLI.
#
# Builds inside the glibc-2.35 container (Dockerfile.builder) so the result
# loads in the Steam runtime, then copies cloud_redirect.so next to this script.
#
# Usage:  ./build.sh
# Needs:  podman or docker.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="cloudredirect-moon-x64-builder"

runtime=""
for c in podman docker; do
	if command -v "$c" >/dev/null 2>&1; then runtime="$c"; break; fi
done
[ -n "$runtime" ] || { echo "need podman or docker" >&2; exit 1; }

# Pin the build id so the container's view of the worktree (which may show
# spurious diffs across the bind mount) doesn't mark the version "-dirty".
GIT_SHA="$(git -C "$HERE" rev-parse --short=7 HEAD 2>/dev/null || echo unknown)"

echo "==> building builder image ($IMAGE)"
"$runtime" build -f "$HERE/Dockerfile.builder" -t "$IMAGE" "$HERE"

echo "==> building x86-64 CloudRedirect hook + CLI in container (sha $GIT_SHA)"
"$runtime" run --rm -v "$HERE":/build:Z -w /build "$IMAGE" bash -c "
  set -e
  rm -rf build
  cmake -S . -B build -DLINUX_32BIT=OFF -DDEPS64_PREFIX=/opt/cr-deps64 \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_COMPILER=gcc-12 -DCMAKE_CXX_COMPILER=g++-12 \
        -DCR_GIT_SHA=$GIT_SHA >/dev/null
  cmake --build build --target cloud_redirect cloud_redirect_cli -j\"\$(nproc)\"
"

cp -f "$HERE/build/cloud_redirect.so" "$HERE/cloud_redirect.so"
cp -f "$HERE/build/cloud_redirect_cli" "$HERE/cloud_redirect_cli"
chmod 755 "$HERE/cloud_redirect.so"
chmod 755 "$HERE/cloud_redirect_cli"

echo "==> done"
for artifact in "$HERE/cloud_redirect.so" "$HERE/cloud_redirect_cli"; do
	file "$artifact"
	if ! file -b "$artifact" | grep -q "ELF 64-bit.*x86-64"; then
		echo "ERROR: $(basename "$artifact") is not x86-64 ELF 64-bit" >&2; exit 1
	fi
	if readelf -V "$artifact" 2>/dev/null | grep -qE "GLIBC_ABI_GNU_TLS|GLIBC_2\.3[6-9]|GLIBC_2\.4[0-9]"; then
		echo "ERROR: $(basename "$artifact") links against too-new glibc" >&2
		exit 1
	fi
done

if nm -D --defined-only "$HERE/cloud_redirect.so" | grep -qE " (curl_|SSL_|EVP_|CRYPTO_|OPENSSL_)"; then
	echo "ERROR: cloud_redirect.so leaks static curl/OpenSSL symbols" >&2
	exit 1
fi
for sym in CloudRedirect_CliMain CR_GetVersion slsteam_local_stats_epoch_v1; do
	if ! nm -D --defined-only "$HERE/cloud_redirect.so" | grep -qE " ${sym}$"; then
		echo "ERROR: required symbol ${sym} missing from cloud_redirect.so exports" >&2
		exit 1
	fi
done
echo "OK: both artifacts are x86-64, Steam-runtime compatible, and cleanly encapsulated"
