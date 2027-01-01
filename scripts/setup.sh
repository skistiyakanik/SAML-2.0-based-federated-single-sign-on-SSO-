#!/usr/bin/env bash
# One-time setup: keys -> users -> metadata -> metadata exchange.
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/gen_certs.sh "${1:-}"
docker compose build
run() { docker compose run --rm --no-deps "$1" python "${@:2}"; }
run idp make_users.py /data/users.json
run idp make_metadata.py /data/own/idp-metadata.xml
run sp  make_metadata.py /data/own/sp-metadata.xml
./scripts/exchange_metadata.sh
echo "Done. Start with: docker compose up"
