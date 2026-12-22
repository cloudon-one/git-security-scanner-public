# Git Security Scanner

Scan a Linux checkout for secrets with Gitleaks and for vulnerable dependencies and infrastructure misconfigurations with Trivy. Version 3 supports AMD64 and ARM64. The Action runs checksum-verified native tools and requires only read access to the repository.

## GitHub Actions

```yaml
name: Security
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: cloudon-one/git-security-scanner-public@v3.0.0
        id: security
        with:
          history: 'true'
```

Pin the Action to the reviewed release commit for production. The scanner downloads release assets over HTTPS and Trivy refreshes vulnerability data and checks from its configured registries. Linux runners need Git, Bash, Python 3.10+, curl, tar, jq and GNU coreutils.

| Input | Default | Behavior |
|---|---|---|
| scan_type | all | all, gitleaks or trivy |
| repository_path | . | Existing directory within the checkout |
| history | false | Add Git history to the Gitleaks working-tree scan. Requires a non-shallow repository root. Trivy always scans the snapshot. |
| fail_on_critical | true | Fail on secrets or Critical findings. Setting false still fails on operational errors. |

Outputs include risk_level, critical_count, high_count, medium_count, low_count, unknown_count, secrets_found, vulnerabilities_found, misconfigurations_found and reports_dir. Critical counts include secrets. Multiple observations of a secret at the same file, line and rule count once. History covers fetched refs. Dependency coverage depends on the manifests and lockfiles Trivy recognizes.

## Local development

Use Linux with Go 1.27.5, Python 3.10+, Git, jq, curl, GNU tar and Docker. Run from this checkout.

```bash
make test
make tools
export PATH="$PWD/.tools/$(go env GOARCH):$PATH"
./run_scans.sh all --repo-path "$PWD" --reports-dir "$(mktemp -d)" --history
make build
make scan
```

For a published release, use `scripts/install-tools.sh /path/to/empty/bin` instead of building tools. Add the destination to PATH. Each run needs a fresh output directory outside the target. For a container, mount the checkout at /scan read-only and an empty directory writable by the container user at /reports. The image defaults to UID 1000. Rootless Docker uses a different UID mapping. To avoid a writable host bind, use a named container and copy /reports out with docker cp after it exits.

For a separate GitHub repository, authenticate GitHub CLI with read-only access. Run `scripts/scan-github.py OWNER/REPO --reports-dir NEW_PATH`. Pass just OWNER to scan accessible repositories for a user or organization. The default limit is 50. Exceeding it fails the operation. Set --limit explicitly when appropriate. The coordinator uses full clones, checks the origin and revision, excludes nested submodules and writes repositories.json after all selected scans finish.

## Results and migration from 2.x

- Exit 0 means the policy passed, 1 means completed with blocking findings, and 2 means incomplete or invalid. Treat every other nonzero status as an operational failure.
- Read schema 3 at json/final-security-report.json. Inspect decision, executive_summary.severity_counts, metadata and findings. The HTML report is in html/ and each completed scanner produces a SARIF file at the report root.
- Exported findings omit secret values and raw snippets. File names and package metadata may still be sensitive. No automatic artifact uploads, PR comments or SARIF posting occur. Restrict any downstream uploads and use short retention.
- Remove github_token, scanner_version, upload_sarif and create_pr_comment inputs. Use reports_dir instead of report_url. Update /scan_target mounts to /scan. Replace the former Python --action commands and environment-driven remote selection with the explicit coordinator. The old Slack integration and standalone OSV and Helm executables are retired.
- Set FAIL_ON_CRITICAL=false only for advisory runs. Trivy registry overrides TRIVY_DB_REPOSITORY and TRIVY_CHECKS_BUNDLE_REPOSITORY are supported. Only use trusted registries.

See [security policy](SECURITY.md), [release procedures](.github/workflows/README.md) and [contributing](CONTRIBUTING.md).
