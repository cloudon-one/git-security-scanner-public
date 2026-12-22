#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/clean" "$tmp/positive"
echo plain > "$tmp/clean/readme.txt"
marker=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
printf 'api_key="%s"\n' "$marker" > "$tmp/positive/Test.java"
for mode in all trivy gitleaks; do
  ./run_scans.sh "$mode" --repo-path "$tmp/clean" --reports-dir "$tmp/$mode"
  jq -e '.decision == "pass" and .executive_summary.total_issues == 0' "$tmp/$mode/json/final-security-report.json"
done
rc=0
./run_scans.sh all --repo-path "$tmp/positive" --reports-dir "$tmp/hit" || rc=$?
test "$rc" = 1
jq -e '.decision == "block" and any(.findings[]; .file=="Test.java")' "$tmp/hit/json/final-security-report.json"
jq -e '.runs[0].results | length>0' "$tmp/hit/gitleaks.sarif"
if grep -rFq "$marker" "$tmp/hit"; then exit 1; fi
rc=0
GITLEAKS_CONFIG_PATH="$tmp/absent" FAIL_ON_CRITICAL=false ./run_scans.sh all --repo-path "$tmp/clean" --reports-dir "$tmp/error" || rc=$?
test "$rc" = 2
if [[ -n ${IMAGE:-} ]]; then
  docker run --rm --user "$(id -u):$(id -g)" --entrypoint python3 "$IMAGE" -I -c '
import os, tempfile
assert os.stat("/tmp").st_mode & 0o7777 == 0o1777
with tempfile.TemporaryDirectory(dir="/tmp"):
    pass
'
  mkdir "$tmp/container"
  rc=0
  docker run --rm --user "$(id -u):$(id -g)" -v "$tmp/positive:/scan:ro" -v "$tmp/container:/reports" "$IMAGE" gitleaks || rc=$?
  test "$rc" = 1 || { echo "::error::Container expected a blocking finding, got exit $rc"; exit 1; }
  jq -e 'any(.findings[]; .file=="Test.java")' "$tmp/container/json/final-security-report.json"
  rc=0
  docker run --rm "$IMAGE" all || rc=$?
  test "$rc" = 2
fi
