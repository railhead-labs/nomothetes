#!/usr/bin/env bash
# Installs nomo for the nomothetes action. Either it downloads nomo-url and
# checks the file's sha256, or it builds nomo from the action's own commit.
# M0 has no signed releases: cosign verification arrives with M2 release
# signing (design §9, §12).
set -euo pipefail

# check_sha256 FILE HEX exits 0 when FILE's sha256 is HEX.
check_sha256() {
  local got
  if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum "$1" | cut -d' ' -f1)"
  else
    got="$(shasum -a 256 "$1" | cut -d' ' -f1)"
  fi
  if [[ "$got" != "$2" ]]; then
    echo "nomo checksum mismatch: got $got, want $2" >&2
    return 1
  fi
}

main() {
  local bin_dir="${NOMO_BIN_DIR:?NOMO_BIN_DIR is required}"
  mkdir -p "$bin_dir"
  if [[ -n "${NOMO_URL:-}" ]]; then
    if [[ "$NOMO_URL" != https://* ]]; then
      echo "nomo-url must start with https://" >&2
      exit 1
    fi
    if [[ ! "${NOMO_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]; then
      echo "nomo-sha256 must be 64 lowercase hex characters" >&2
      exit 1
    fi
    local tmp="$bin_dir/nomo.download"
    curl -fsSL --proto '=https' --retry 3 -o "$tmp" "$NOMO_URL"
    if ! check_sha256 "$tmp" "$NOMO_SHA256"; then
      rm -f "$tmp"
      exit 1
    fi
    chmod 0755 "$tmp"
    mv "$tmp" "$bin_dir/nomo"
  else
    local src="${NOMO_SRC:?NOMO_SRC is required}"
    (cd "$src" && GOTOOLCHAIN=auto GOFLAGS=-mod=readonly go build -trimpath -o "$bin_dir/nomo" ./cmd/nomo)
  fi
  "$bin_dir/nomo" version -o json >/dev/null
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
