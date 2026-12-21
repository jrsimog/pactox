#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <version-without-v> <sha256sums-file>" >&2
  exit 2
fi

VERSION="${1#v}"
SUMS_FILE="$2"

if [ ! -f "${SUMS_FILE}" ]; then
  echo "SHA256SUMS file not found: ${SUMS_FILE}" >&2
  exit 2
fi

lookup_sum() {
  local archive="$1"
  local hash
  hash="$(awk -v file="${archive}" '$2 == file || $2 == "*" file { print $1; exit }' "${SUMS_FILE}")"
  if [ -z "${hash}" ]; then
    echo "Missing checksum for ${archive} in ${SUMS_FILE}" >&2
    exit 2
  fi
  printf '%s' "${hash}"
}

SHA_DARWIN_ARM64="$(lookup_sum "pactox-aarch64-apple-darwin.tar.gz")"
SHA_DARWIN_X64="$(lookup_sum "pactox-x86_64-apple-darwin.tar.gz")"
SHA_LINUX_ARM64="$(lookup_sum "pactox-aarch64-unknown-linux-gnu.tar.gz")"
SHA_LINUX_X64="$(lookup_sum "pactox-x86_64-unknown-linux-gnu.tar.gz")"

cat <<EOF
class Pactox < Formula
  desc "All-in-one Rust auditor for MCP contracts, schema compatibility, token budgets, and security"
  homepage "https://jrsimog.github.io/pactox/"
  version "${VERSION}"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-aarch64-apple-darwin.tar.gz"
      sha256 "${SHA_DARWIN_ARM64}"
    else
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-x86_64-apple-darwin.tar.gz"
      sha256 "${SHA_DARWIN_X64}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "${SHA_LINUX_ARM64}"
    else
      url "https://github.com/jrsimog/pactox/releases/download/v#{version}/pactox-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "${SHA_LINUX_X64}"
    end
  end

  def install
    bin.install "pactox"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pactox --version")
  end
end
EOF
