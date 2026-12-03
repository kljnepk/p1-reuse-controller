#!/usr/bin/env bash
# Install the native python-build-standalone runtime for the R016 acceptance job.
set -euo pipefail

version=$1
release=20250409
machine=$(uname -m)
case "$machine" in
  arm64)
    target=aarch64
    digest=2d6477ecd10191675b7e7979e4b9e811fef36833ef3a7f3aa445eec305ce59a2
    ;;
  x86_64)
    target=x86_64
    digest=d0d51fa22c0e99b58de1b1b4baeca467d6fd0a1424c7509ea280c0796306c481
    ;;
  *) echo "Unsupported macOS CPU: $machine" >&2; exit 1 ;;
esac

runtime=$(mktemp -d "$RUNNER_TEMP/r016-python.XXXXXXXX")
asset="cpython-${version}%2B${release}-${target}-apple-darwin-install_only.tar.gz"
curl --fail --location --silent --show-error --retry 3 --proto '=https' --proto-redir '=https' \
  "https://github.com/astral-sh/python-build-standalone/releases/download/${release}/${asset}" \
  --output "$runtime/archive.tar.gz"
(
  cd "$runtime"
  printf '%s  archive.tar.gz\n' "$digest" | shasum -a 256 -c -
  tar -xzf archive.tar.gz
)

# HTTPServer resolves its bound address before the GTFS worker announces readiness.
measure_lookup() {
  "$1" -I -B -S - "$2" "$version" "$machine" <<'PY'
import platform
import socket
import sys
import time

label, version, machine = sys.argv[1:]
if (platform.python_version(), platform.machine()) != (version, machine):
    raise SystemExit(f"Unexpected {label} Python version or architecture")
start = time.monotonic()
socket.getfqdn("127.0.0.1")
print(f"{label} Python {version} {machine}: loopback lookup {time.monotonic() - start:.3f} s")
PY
}

measure_lookup "$runtime/python/bin/python3" standalone
measure_lookup "$(command -v python)" setup-python
printf '%s\n' "$runtime/python/bin" >> "$GITHUB_PATH"
