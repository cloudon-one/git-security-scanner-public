#!/usr/bin/env python3
"""Authenticated GitHub acquisition, separated from the scanner process."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

SCANNER = Path(__file__).resolve().parents[1] / "run_scans.sh"


def fetch(args, directory):
    return subprocess.run(args, cwd=directory, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, timeout=600,
                          env={**os.environ, "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1",
                               "GIT_TERMINAL_PROMPT": "0"}).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="GitHub OWNER or OWNER/REPO")
    parser.add_argument("--reports-dir", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()
    pattern = r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+"
    output = args.reports_dir.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    names = [args.target]
    if "/" not in args.target:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", args.target) or args.limit < 1:
            parser.error("Invalid owner or limit")
        repos = json.loads(fetch(["gh", "repo", "list", args.target, "--json", "nameWithOwner",
                                  "--limit", str(args.limit + 1)], output))
        if not repos or len(repos) > args.limit:
            parser.error("Empty repository list or limit exceeded. Check access and --limit.")
        names = [repo["nameWithOwner"] for repo in repos]
    results = {}
    for name in names:
        if (not re.fullmatch(pattern, name) or name.split("/")[1] in (".", "..")
                or name.split("/")[0].lower() != args.target.split("/")[0].lower()):
            parser.error("Unexpected repository identity")
        with tempfile.TemporaryDirectory() as work:
            checkout = Path(work) / "checkout"
            url = f"https://github.com/{name}.git"
            fetch(["git", "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
                   "clone", "--no-recurse-submodules", url, str(checkout)], work)
            if fetch(["git", "remote", "get-url", "origin"], checkout) != url:
                parser.error("Checkout identity mismatch")
            revision = fetch(["git", "rev-parse", "HEAD"], checkout)
            env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
            env.update(GITHUB_REPOSITORY=name, GITHUB_SHA=revision)
            dest = output / name
            status = subprocess.run([SCANNER, "all", "--history", "--repo-path", checkout,
                                     "--reports-dir", dest], env=env, cwd=work).returncode
            if status not in (0, 1):
                return 2
            report = json.loads((dest / "json/final-security-report.json").read_text())
            if report["metadata"]["revision"] != revision:
                return 2
            results[name] = {"revision": revision, "decision": report["decision"],
                             "summary": report["executive_summary"]}
    (output / "repositories.json").write_text(json.dumps(results, indent=2))
    return int(any(item["decision"] == "block" for item in results.values()))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("GitHub scan incomplete. Check authentication, target and report directory.", file=sys.stderr)
        sys.exit(2)
