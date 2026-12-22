#!/bin/sh
set -eu

REPO="jrsimog/pactox"
DEFAULT_INSTALL_DIR="${HOME}/.local/bin"
INSTALL_DIR="${PACTOX_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"
VERSION_INPUT="${PACTOX_VERSION:-latest}"

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

validate_version() {
  case "$1" in
    latest)
      printf '%s' "latest"
      ;;
    *)
      normalized="${1#v}"
      version_tag="v${normalized}"
      if ! printf '%s' "$version_tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$'; then
        fail "invalid PACTOX_VERSION '$1'. Expected 'latest' or semver such as '0.2.0' or 'v0.2.0'."
      fi
      printf '%s' "$version_tag"
      ;;
  esac
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "${os}-${arch}" in
    Linux-x86_64|Linux-amd64)
      printf '%s' "x86_64-unknown-linux-gnu"
      ;;
    Linux-aarch64|Linux-arm64)
      printf '%s' "aarch64-unknown-linux-gnu"
      ;;
    Darwin-arm64|Darwin-aarch64)
      printf '%s' "aarch64-apple-darwin"
      ;;
    Darwin-x86_64|Darwin-amd64)
      printf '%s' "x86_64-apple-darwin"
      ;;
    *)
      fail "unsupported platform '${os}-${arch}'. Install from crates.io instead: cargo install pactox"
      ;;
  esac
}

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    fail "curl or wget is required to download pactox."
  fi
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{ print $1 }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{ print $NF }'
  else
    fail "sha256sum, shasum, or openssl is required to verify the download checksum."
  fi
}

main() {
  version_tag="$(validate_version "$VERSION_INPUT")"
  target="$(detect_target)"
  archive="pactox-${target}.tar.gz"

  if [ "$version_tag" = "latest" ]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${version_tag}"
  fi

  command -v tar >/dev/null 2>&1 || fail "tar is required to extract the release archive."

  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT INT TERM

  printf 'Downloading %s (%s)...\n' "$archive" "$version_tag"
  download_file "${base_url}/${archive}" "${tmp_dir}/${archive}"
  download_file "${base_url}/SHA256SUMS" "${tmp_dir}/SHA256SUMS"

  expected_hash="$(awk -v file="$archive" '$2 == file || $2 == "*" file { print $1; exit }' "${tmp_dir}/SHA256SUMS")"
  [ -n "$expected_hash" ] || fail "checksum entry not found for ${archive} in SHA256SUMS."

  actual_hash="$(compute_sha256 "${tmp_dir}/${archive}")"
  expected_lower="$(printf '%s' "$expected_hash" | tr '[:upper:]' '[:lower:]')"
  actual_lower="$(printf '%s' "$actual_hash" | tr '[:upper:]' '[:lower:]')"

  if [ "$expected_lower" != "$actual_lower" ]; then
    fail "SHA-256 verification failed for ${archive} (expected ${expected_lower}, got ${actual_lower})."
  fi

  tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir"
  [ -f "${tmp_dir}/pactox" ] || fail "extracted archive did not contain the 'pactox' binary."

  mkdir -p "$INSTALL_DIR"
  staged="${INSTALL_DIR}/.pactox.tmp.$$"
  cp "${tmp_dir}/pactox" "$staged"
  chmod 0755 "$staged"
  mv -f "$staged" "${INSTALL_DIR}/pactox"

  installed_version="$("${INSTALL_DIR}/pactox" --version)"
  printf 'Installed %s to %s/pactox (SHA-256 verified).\n' "$installed_version" "$INSTALL_DIR"

  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*)
      ;;
    *)
      printf 'Note: %s is not in your PATH. Add it with:\n' "$INSTALL_DIR"
      printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
      ;;
  esac
}

main "$@"
