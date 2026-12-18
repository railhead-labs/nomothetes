#!/usr/bin/env bash
# Runs `nomo lint` or `nomo verify` for the nomothetes action. Inputs arrive as
# environment variables and are never interpolated into this script.
set -euo pipefail

case "${NOMO_COMMAND:-}" in
  lint | verify) ;;
  *)
    echo "command must be lint or verify" >&2
    exit 2
    ;;
esac

base="${NOMO_BASE:-}"
if [[ -z "$base" ]]; then
  if [[ -z "${NOMO_DEFAULT_BASE_REF:-}" ]]; then
    echo "base is empty and this run is not for a pull request" >&2
    exit 2
  fi
  base="origin/${NOMO_DEFAULT_BASE_REF}"
fi
if [[ ! "$base" =~ ^[A-Za-z0-9._/-]+$ ]]; then
  echo "base may hold only letters, digits, '.', '_', '/' and '-'" >&2
  exit 2
fi
if [[ "$base" == -* ]]; then
  echo "base must not start with '-'" >&2
  exit 2
fi

args=("$NOMO_COMMAND" --changed "$base" -o github)
if [[ -n "${NOMO_CILIUM_MINOR:-}" ]]; then
  args+=(--cilium-minor "$NOMO_CILIUM_MINOR")
fi
if [[ "$NOMO_COMMAND" == verify && -n "${NOMO_KUBECONFIG:-}" ]]; then
  args+=(--kubeconfig "$NOMO_KUBECONFIG")
fi
if [[ "$NOMO_COMMAND" == lint ]]; then
  unset GITHUB_TOKEN # lint never calls GitHub
fi
exec "${NOMO_BIN:?NOMO_BIN is required}" "${args[@]}"
