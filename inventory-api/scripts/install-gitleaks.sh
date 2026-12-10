#!/usr/bin/env bash
# Installs a pinned, checksum-verified gitleaks release on Linux (x64 / arm64).
#
# Usage:
#   sudo ./scripts/install-gitleaks.sh                 # installs to /usr/local/bin
#   INSTALL_DIR="$HOME/.local/bin" ./scripts/install-gitleaks.sh
#   GITLEAKS_VERSION=8.30.1 ./scripts/install-gitleaks.sh
set -euo pipefail

VERSION="${GITLEAKS_VERSION:-8.30.1}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

case "$(uname -m)" in
  x86_64|amd64)  ARCH="x64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

ASSET="gitleaks_${VERSION}_linux_${ARCH}.tar.gz"
BASE_URL="https://github.com/gitleaks/gitleaks/releases/download/v${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET} ..."
curl -sSfL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -sSfL "${BASE_URL}/gitleaks_${VERSION}_checksums.txt" -o "${TMP_DIR}/checksums.txt"

echo "Verifying checksum ..."
( cd "$TMP_DIR" && grep " ${ASSET}\$" checksums.txt | sha256sum -c - )

tar -xzf "${TMP_DIR}/${ASSET}" -C "$TMP_DIR" gitleaks
mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/gitleaks" "${INSTALL_DIR}/gitleaks"

echo "Installed: $("${INSTALL_DIR}/gitleaks" version) -> ${INSTALL_DIR}/gitleaks"
