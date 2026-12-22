# Security policy

Report sensitive issues privately to the maintainers through GitHub private vulnerability reporting when enabled, or use the organization’s verified security contact. Never attach credentials, raw scanner output or private source to public issues. Include the release commit, platform, mode and a synthetic reproduction.

The maintained line is the latest 3.x patch after release. Migrate 2.x consumers using README.md. Until migration, run independent required dependency and secret checks. Supported targets are Linux AMD64 and ARM64.

## Response and maintenance

- Release owners triage false passes and confirmed credential exposure immediately. Pause promotion, isolate affected runs, restrict report access and rotate confirmed exposures. Review failed clone logs and historical artifacts before removal under the retention policy.
- Triage Critical and High advisories within one business day. Target fixes within seven days. Record each exception's owner, affected digest, applicability evidence and expiration. No automated release bypass is configured.
- Review scheduled scan status weekly. Rebuild both architectures and review tool, base image, Action and database freshness. Investigate missed runs, unsupported checks or a vulnerability database older than 24 hours. Review coverage and false positives monthly.
- Keep production tokens out of pull requests. Require both native verification jobs in branch rules and restrict the release environment to approved release tags and reviewers. Repository administrators own these GitHub settings.
- For rollback, suspend the release workflow and pin callers to the last verified Action commit and corresponding image digest. Recheck a clean fixture, a positive fixture and a broken scan before restoring deployment. Never reassign a published version tag.
