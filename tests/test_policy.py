import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import secrets
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("scanner", ROOT / "git-audit-script.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


class Policy(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.root = self.work / "target"
        self.root.mkdir()
        (self.root / "file").touch()
        self.out = self.work / "out"
        self.secret = secrets.token_hex(16)
        self.data = {"gitleaks": [], "trivy": {
            "SchemaVersion": 2, "ArtifactName": "target", "Results": []}}
        self.runner = patch.object(scanner, "run", side_effect=self.fake)
        self.runner.start()
        self.addCleanup(self.runner.stop)

    def fake(self, args, cwd):
        flag = "--output" if args[0] == "trivy" else "--report-path"
        path = Path(args[args.index(flag) + 1])
        path.write_text(json.dumps(self.data[args[0]]))

    def check_scan(self, tools=scanner.TOOLS, enforce=True):
        return scanner.scan(self.root, tools, self.out, enforce, False)

    def read(self):
        return json.loads((self.out / "json/final-security-report.json").read_text())

    def test_single_critical(self):
        self.data["trivy"]["Results"] = [{"Target": "dependencies", "Vulnerabilities": [
            {"VulnerabilityID": "fixture", "Severity": "CRITICAL"}]}]
        self.assertEqual(self.check_scan(("trivy",)), 1)
        self.assertEqual(self.read()["executive_summary"]["risk_level"], "CRITICAL")
        self.assertEqual(self.read()["decision"], "block")

    def test_severity_not_volume(self):
        self.data["trivy"]["Results"] = [{"Target": "config", "Misconfigurations": [
            {"ID": "fixture", "Severity": "LOW"}] * 40}]
        self.assertEqual(self.check_scan(), 0)
        self.assertEqual(self.read()["executive_summary"]["risk_level"], "LOW")

    def test_critical_config(self):
        self.data["trivy"]["Results"] = [{"Target": "config", "Misconfigurations": [
            {"ID": "fixture", "Severity": "CRITICAL"}]}]
        self.assertEqual(self.check_scan(), 1)

    def test_redaction(self):
        self.data["gitleaks"] = [{"RuleID": "rule", "File": "test.java",
                                  "Secret": self.secret, "Match": self.secret}]
        self.assertEqual(self.check_scan(("gitleaks",)), 1)
        for file in self.out.rglob("*"):
            if file.is_file():
                self.assertNotIn(self.secret, file.read_text())
        self.assertEqual(self.read()["findings"][0]["file"], "test.java")

    def test_missing_tool_report(self):
        with patch.object(scanner, "run", return_value=""), self.assertRaises(scanner.ScanError):
            self.check_scan(enforce=False)

    def test_malformed_report(self):
        for body in ("{", "null", "{}", '{"Results":[]}'):
            (self.work / "broken").write_text(body)
            with self.assertRaises(scanner.ScanError):
                scanner.load_result("trivy", self.work / "broken")

    def test_missing_target_and_stale_output(self):
        with self.assertRaises(scanner.ScanError):
            scanner.scan(self.work / "absent", scanner.TOOLS, self.out, True, False)
        self.assertEqual(self.check_scan(), 0)
        with self.assertRaises(scanner.ScanError):
            self.check_scan()

    def test_timeout_and_process_error(self):
        self.runner.stop()
        for error in (subprocess.TimeoutExpired("test", 1), subprocess.CalledProcessError(1, "test")):
            with patch.object(subprocess, "run", side_effect=error), self.assertRaises(scanner.ScanError):
                self.check_scan(enforce=False)

    def test_unsupported_mode(self):
        result = subprocess.run([ROOT / "run_scans.sh", "unsupported"], capture_output=True)
        self.assertEqual(result.returncode, 2)
