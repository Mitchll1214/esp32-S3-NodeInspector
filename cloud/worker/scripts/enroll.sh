#!/usr/bin/env bash
# Enrol a device into the ProxyInspector cloud database.
#
#   ./enroll.sh <device_name> <token> [--remote]
#
# The token you pass here is the one you type into the device's web admin
# (api_token). Only its sha256 goes into the database; the plain token is never
# stored or printed back.
#
# Requires: bash, sha256sum (or shasum), npx wrangler logged in, and
# cloud/worker/wrangler.toml already pointing at your D1 database.
set -eu

NAME="${1:-}"
TOKEN="${2:-}"
SCOPE="--remote"

if [ -z "$NAME" ] || [ -z "$TOKEN" ]; then
  echo "usage: $0 <device_name> <token> [--remote|--local]" >&2
  exit 2
fi
if [ "${3:-}" = "--local" ]; then
  SCOPE="--local"
fi
if [ "${#TOKEN}" -lt 24 ]; then
  echo "error: token must be at least 24 characters" >&2
  exit 2
fi

if command -v sha256sum >/dev/null 2>&1; then
  HASH=$(printf '%s' "$TOKEN" | sha256sum | cut -d' ' -f1)
elif command -v shasum >/dev/null 2>&1; then
  HASH=$(printf '%s' "$TOKEN" | shasum -a 256 | cut -d' ' -f1)
else
  echo "error: need sha256sum or shasum" >&2
  exit 2
fi

SQL="INSERT INTO devices (name, token_hash, enabled, created_at, cfg_version)
     VALUES ('${NAME}', '${HASH}', 1, unixepoch(), 0)
     ON CONFLICT(name) DO UPDATE SET token_hash = excluded.token_hash, enabled = 1;"

cd "$(dirname "$0")/.."
echo "enrolling '$NAME' ($SCOPE) ..."
npx --yes wrangler d1 execute proxyinspector --command "$SQL" $SCOPE

echo "done. In the device web admin set:"
echo "  api_base_url = (your worker URL)"
echo "  api_token    = <the token you passed>"
