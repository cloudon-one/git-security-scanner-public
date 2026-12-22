#!/usr/bin/env bash
# Exercise the exact installer, checksums, outputs and exit codes before a release.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GITHUB_ACTION_PATH=$PWD GITHUB_WORKSPACE=$tmp/workspace RUNNER_TEMP=$tmp
export SCANNER_ARCHIVE_DIR=$PWD/dist GITHUB_OUTPUT=$tmp/outputs
mkdir -p "$GITHUB_WORKSPACE/sub"
printf 'api_key="%s"\n' "$(python3 -c 'import secrets; print(secrets.token_hex(16))')" > "$GITHUB_WORKSPACE/sub/README.md"
export TARGET=sub MODE=all HISTORY=false FAIL_ON_CRITICAL=true
rc=0
scripts/action.sh || rc=$?
test "$rc" = 1
grep -qx 'risk_level=CRITICAL' "$GITHUB_OUTPUT"
grep -Eq '^secrets_found=[1-9][0-9]*$' "$GITHUB_OUTPUT"
rc=0
TARGET=.. scripts/action.sh || rc=$?
test "$rc" = 2
rc=0
MODE=unexpected scripts/action.sh || rc=$?
test "$rc" = 2
