#!/usr/bin/env bash
# Install a pinned, checksum-verified mcp-publisher (MCP Registry CLI).
#
#   scripts/install-mcp-publisher.sh [dest-dir]     # default: current directory
#
# Used by .github/workflows/mcp-registry-publish.yml. The version and the
# SHA-256 below are recorded in this repository; the tarball is verified
# BEFORE it is unpacked, and anything but linux/amd64 (the GitHub runner this
# is used on) is refused rather than falling back to an unverified download.
#
# To bump: pick a release of modelcontextprotocol/registry, take the
# mcp-publisher_linux_amd64.tar.gz line from its registry_<version>_checksums.txt,
# confirm it against a hash you computed yourself, and update both values.
# The release bundle (<asset>.sigstore.json) is a keyless signature from
# .github/workflows/release.yml of that repository at the release tag.
set -euo pipefail

MCP_PUBLISHER_VERSION="1.8.63"
MCP_PUBLISHER_LINUX_AMD64_SHA256="f941fe70294f400d98705b584c889d68172409eca22b392cc1e0a59eaf2ae043"

os="$(uname -s)"
arch="$(uname -m)"
if [ "$os" != "Linux" ] || { [ "$arch" != "x86_64" ] && [ "$arch" != "amd64" ]; }; then
  echo "install-mcp-publisher: only linux/amd64 has a recorded checksum (got $os/$arch)" >&2
  exit 1
fi

dest="${1:-.}"
asset="mcp-publisher_linux_amd64.tar.gz"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

curl -fsSL --proto '=https' --proto-redir '=https' -o "$work/$asset" \
  "https://github.com/modelcontextprotocol/registry/releases/download/v${MCP_PUBLISHER_VERSION}/${asset}"
echo "${MCP_PUBLISHER_LINUX_AMD64_SHA256}  $work/$asset" | sha256sum -c -

mkdir -p "$dest"
tar -xzf "$work/$asset" -C "$dest" mcp-publisher
