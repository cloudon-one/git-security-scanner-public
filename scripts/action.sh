#!/usr/bin/env bash
set -euo pipefail
umask 077
case "$MODE" in all|gitleaks|trivy) ;; *) exit 2 ;; esac
case "$FAIL_ON_CRITICAL" in true|false) ;; *) exit 2 ;; esac
case "$HISTORY" in true) options=(--history) ;; false) options=() ;; *) exit 2 ;; esac
[[ -n "$TARGET" && "$TARGET" != /* && "$TARGET" != *$'\n'* ]] || exit 2
workspace=$(realpath -e -- "$GITHUB_WORKSPACE")
root=$(realpath -e -- "$workspace/$TARGET")
[[ -d "$root" && ( "$root" == "$workspace" || "$root" == "$workspace/"* ) ]] || exit 2
cd "$GITHUB_ACTION_PATH"
work=$(mktemp -d "$RUNNER_TEMP/scanner.XXXXXXXX")
./scripts/install-tools.sh "$work/bin"
export PATH="$work/bin:$PATH"
export GITLEAKS_CONFIG_PATH="$GITHUB_ACTION_PATH/gitleaks.toml"
out="$work/reports"
status=0
./run_scans.sh "$MODE" --repo-path "$root" --reports-dir "$out" "${options[@]}" || status=$?
if (( status > 1 )); then exit "$status"; fi
report="$out/json/final-security-report.json"
jq -e '.schema_version == 3 and (.executive_summary.severity_counts | type == "object")' "$report" >/dev/null
{
  echo "reports_dir=$out"
  jq -r '.executive_summary |
    "risk_level=\(.risk_level)",
    "secrets_found=\(.gitleaks_secrets_found)",
    "vulnerabilities_found=\(.trivy_vulnerabilities_found)",
    "misconfigurations_found=\(.trivy_misconfigurations_found)",
    (.severity_counts | to_entries[] | "\(.key | ascii_downcase)_count=\(.value)")' "$report"
} >> "$GITHUB_OUTPUT"
exit "$status"
