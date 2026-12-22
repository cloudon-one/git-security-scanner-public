#!/usr/bin/env python3
"""Run security checks in isolation and export only allowlisted finding fields."""
import argparse
import collections
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from urllib.parse import quote

LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
TOOLS = ("gitleaks", "trivy")
CONFIG = Path(__file__).resolve().with_name("gitleaks.toml")


class ScanError(Exception):
    pass


def run(args, cwd, timeout=600):
    env = {key: value for key, value in os.environ.items()
           if key in {"HOME", "PATH", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
                      "https_proxy", "http_proxy", "no_proxy", "SSL_CERT_FILE",
                      "TRIVY_CACHE_DIR", "TRIVY_DB_REPOSITORY",
                      "TRIVY_CHECKS_BUNDLE_REPOSITORY"}}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_COUNT="1",
               GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0=str(cwd))
    try:
        return subprocess.run(args, cwd=cwd, env=env, check=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScanError(f"{args[0]} failed ({type(exc).__name__})") from None


def load_result(tool, path):
    try:
        data = json.loads(path.read_bytes())
        if tool == "gitleaks":
            if not isinstance(data, list):
                raise ValueError
            for item in data:
                if not item["RuleID"] or not item["File"]:
                    raise ValueError
        else:
            if data["SchemaVersion"] != 2 or not data["ArtifactName"]:
                raise ValueError
            results = data.get("Results", [])
            if not isinstance(results, list):
                raise ValueError
            for result in results:
                if not result["Target"]:
                    raise ValueError
                for key, identifier in (("Vulnerabilities", "VulnerabilityID"),
                                        ("Misconfigurations", "ID")):
                    items = result.get(key, [])
                    if not isinstance(items, list):
                        raise ValueError
                    for item in items:
                        if not item[identifier] or item["Severity"] not in LEVELS:
                            raise ValueError
        return data
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise ScanError(f"{tool} produced an invalid or missing report") from None


def safe_location(path, root):
    name = str(path)
    if os.path.isabs(name):
        try:
            name = str(Path(name).relative_to(root))
        except ValueError:
            return "unknown"
    if ".." in Path(name).parts or any(ord(c) < 32 for c in name):
        return "unknown"
    return name


def normalize(data, root):
    findings = []
    for item in data.get("gitleaks", []):
        findings.append(dict(tool="gitleaks", kind="secret", severity="CRITICAL",
                             rule=item["RuleID"], file=safe_location(item["File"], root),
                             line=max(1, int(item.get("StartLine", 1)))))
    for result in data.get("trivy", {}).get("Results", []):
        for key, kind, field in (("Vulnerabilities", "vulnerability", "VulnerabilityID"),
                                 ("Misconfigurations", "misconfiguration", "ID")):
            for item in result.get(key, []):
                finding = dict(tool="trivy", kind=kind, severity=item["Severity"],
                               rule=item[field], file=safe_location(result["Target"], root),
                               line=max(1, int(item.get("CauseMetadata", {}).get("StartLine", 1))))
                if key == "Vulnerabilities":
                    for name in ("PkgName", "InstalledVersion", "FixedVersion"):
                        finding[name] = item.get(name, "")
                findings.append(finding)
    return findings


def generate_dynamic_recommendations(detailed_reports):
    advice = {key: [] for key in ("critical", "high", "medium", "low", "info")}
    if detailed_reports.get("gitleaks"):
        advice["critical"].append("Secrets detected. Rotate affected credentials and review access.")
    if any(v["Severity"] == "CRITICAL" for r in detailed_reports.get("trivy-fs", {}).get("Results", [])
           for v in r.get("Vulnerabilities", [])):
        advice["critical"].append("Resolve critical vulnerabilities detected before release.")
    if not advice["critical"]:
        advice["info"].append("Review remaining findings and keep dependencies current.")
    return advice


def generate_combined_report(owner, repo, scan_summary, detailed_reports):
    secrets = scan_summary.get("gitleaks", {}).get("findings_count", 0)
    trivy = scan_summary.get("trivy-fs", {})
    vulns = trivy.get("vulnerabilities_count", 0)
    configs = trivy.get("misconfigurations_count", 0)
    counts = dict.fromkeys(LEVELS, 0)
    counts["CRITICAL"] = secrets
    for result in detailed_reports.get("trivy-fs", {}).get("Results", []):
        for field in ("Vulnerabilities", "Misconfigurations"):
            for item in result.get(field, []):
                counts[item["Severity"]] += 1
    total = secrets + vulns + configs
    counts["UNKNOWN"] += total - sum(counts.values())
    risk = next((level for level in LEVELS if counts[level]), "INFO")
    return {
        "schema_version": 3,
        "metadata": {"owner": owner, "repository": repo,
                     "scan_date": datetime.now(timezone.utc).isoformat()},
        "executive_summary": {
            "total_issues": total, "risk_level": risk, "severity_counts": counts,
            "secret_exposure_risk": "CRITICAL" if secrets else "LOW",
            "gitleaks_secrets_found": secrets, "trivy_vulnerabilities_found": vulns,
            "trivy_misconfigurations_found": configs,
        },
        "recommendations": generate_dynamic_recommendations(detailed_reports),
    }


def convert_json_to_html(report):
    meta = report["metadata"]
    title = html.escape(f"{meta['owner']}/{meta['repository']}")
    summary = html.escape(json.dumps(report["executive_summary"], indent=2))
    advice = "".join(f"<li>{html.escape(s)}</li>" for group in report["recommendations"].values()
                     for s in group)
    rows = "".join("<tr>" + "".join(f"<td>{html.escape(str(item.get(k, '')))}</td>"
                   for k in ("severity", "rule", "file", "line", "PkgName", "FixedVersion"))
                   + "</tr>" for item in report.get("findings", []))
    return (f'<!DOCTYPE html><html lang="en"><meta charset="utf-8"><title>{title}</title>'
            f'<h1>{title}</h1><pre>{summary}</pre><ul>{advice}</ul><table>'
            '<tr><th>Severity</th><th>Rule</th><th>File</th><th>Line</th>'
            f'<th>Package</th><th>Fixed in</th></tr>{rows}</table></html>')


def sarif(tool, findings):
    results = []
    for item in findings:
        if item["tool"] != tool:
            continue
        results.append({
            "ruleId": item["rule"],
            "level": {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}.get(
                item["severity"], "note"),
            "message": {"text": f"{item['severity']} {item['kind']} {item['rule']}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(item["file"])},
                "region": {"startLine": item["line"]}}}],
        })
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool}}, "results": results}]}


def scan(root, tools, output, enforce, history):
    if not root.is_dir() or not any(p.name != ".git" and not p.is_symlink() for p in root.iterdir()):
        raise ScanError("Missing or empty scan target")
    if history and not (root / ".git").exists():
        raise ScanError("Full history requires a Git checkout root")
    if output == root or output.is_relative_to(root):
        raise ScanError("Reports must be outside the scan target")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ScanError("Use a fresh, empty report directory")
    data = {}
    revision = None
    with tempfile.TemporaryDirectory() as work:
        for tool in tools:
            path = Path(work) / (tool + ".json")
            if tool == "gitleaks":
                config = Path(os.getenv("GITLEAKS_CONFIG_PATH", CONFIG)).resolve()
                args = ["gitleaks", "dir", str(root), "--config", str(config), "--redact=100",
                        "--exit-code=0", "--report-format=json", "--report-path", str(path),
                        "--gitleaks-ignore-path", work]
                run(args, work)
                data[tool] = load_result(tool, path)
                if history:
                    git = ["git", "-C", str(root)]
                    if run(git + ["rev-parse", "--is-shallow-repository"], root) != "false":
                        raise ScanError("Full history requires fetch-depth 0")
                    revision = run(git + ["rev-parse", "HEAD"], root)
                    args[1] = "git"
                    path.unlink()
                    run(args + ["--log-opts=--all"], root)
                    data[tool].extend(load_result(tool, path))
            else:
                run(["trivy", "fs", "--scanners", "vuln,misconfig",
                     "--format", "json", "--output", str(path), "--exit-code", "0",
                     "--ignorefile", os.devnull, str(root)], work)
                data[tool] = load_result(tool, path)
    findings = normalize(data, root)
    # A working-tree secret can also be present in HEAD. Count its location once.
    seen = set()
    unique = []
    for finding in findings:
        if finding["kind"] == "secret":
            location = (finding["rule"], finding["file"], finding["line"])
            if location in seen:
                continue
            seen.add(location)
        unique.append(finding)
    findings = unique
    kinds = collections.Counter(item["kind"] for item in findings)
    summary = {"gitleaks": {"findings_count": kinds["secret"]},
               "trivy-fs": {"vulnerabilities_count": kinds["vulnerability"],
                            "misconfigurations_count": kinds["misconfiguration"]}}
    owner, _, repo = os.getenv("GITHUB_REPOSITORY", "local/" + root.name).partition("/")
    report = generate_combined_report(owner, repo, summary,
                                      {"gitleaks": data.get("gitleaks"), "trivy-fs": data.get("trivy", {})})
    report["metadata"].update(tools=tools, revision=revision or os.getenv("GITHUB_SHA"),
                              target=root.name, history=history)
    report["findings"] = findings
    stats = report["executive_summary"]
    blocked = enforce and stats["severity_counts"]["CRITICAL"] > 0
    report["decision"] = "block" if blocked else "pass"
    for tool in tools:
        (output / (tool + ".sarif")).write_text(json.dumps(sarif(tool, findings)))
    for ext, body in (("html", convert_json_to_html(report)), ("json", json.dumps(report, indent=2))):
        (output / ext).mkdir()
        (output / ext / ("final-security-report." + ext)).write_text(body)
    print(json.dumps(stats))
    return int(blocked)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", action="version", version="%(prog)s 3.0.0")
    parser.add_argument("mode", choices=("all", *TOOLS), nargs="?", default="all")
    parser.add_argument("--repo-path", type=Path, default=os.getenv("REPO_PATH", "/scan"))
    parser.add_argument("--reports-dir", type=Path, default=os.getenv("REPORTS_DIR", "/reports"))
    parser.add_argument("--history", action="store_true")
    args = parser.parse_args()
    enforce = os.getenv("FAIL_ON_CRITICAL", "true")
    if enforce not in ("true", "false"):
        parser.error("FAIL_ON_CRITICAL must be true or false")
    try:
        return scan(args.repo_path.resolve(), TOOLS if args.mode == "all" else (args.mode,),
                    args.reports_dir.resolve(), enforce == "true", args.history and args.mode != "trivy")
    except OSError as exc:
        # Keep paths, command arguments and report contents out of CI logs.
        print(f"Scanner filesystem error ({type(exc).__name__}, errno={exc.errno}). "
              "Check target access, report directory permissions and temporary storage.", file=sys.stderr)
        return 2
    except (ScanError, TypeError, ValueError, KeyError) as exc:
        print(str(exc) if isinstance(exc, ScanError) else "Invalid scan report",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
