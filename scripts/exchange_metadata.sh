#!/usr/bin/env bash
# The federation step: each side imports ONLY the other's public metadata.
set -euo pipefail
cd "$(dirname "$0")/.."
cp runtime/idp/own/idp-metadata.xml runtime/sp/partner/idp-metadata.xml
cp runtime/sp/own/sp-metadata.xml  runtime/idp/partner/sp-metadata.xml
sha256sum runtime/*/own/*.xml runtime/*/partner/*.xml
