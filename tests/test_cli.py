"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [f"IOS-{i:03d}" for i in range(1, 16)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "iosaudit", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "iosaudit 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_unknown_command_is_usage_error(self):
        proc = run_cli("explode")
        self.assertEqual(proc.returncode, 2)


class ExampleScanTests(unittest.TestCase):
    def test_examples_default_text_exit_one(self):
        proc = run_cli("scan", "examples")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("iosaudit 1.0.0: scanned 4 files, 31 findings", proc.stdout)
        self.assertIn("(critical 5, high 12, medium 13, low 1)", proc.stdout)
        self.assertIn("[CRITICAL] IOS-001 VTY lines allow Telnet", proc.stdout)

    def test_telnet_snmp_exit_one(self):
        proc = run_cli("scan", "examples/telnet-snmp.cfg")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 12 findings", proc.stdout)
        self.assertIn("examples/telnet-snmp.cfg line 6 (global)", proc.stdout)

    def test_legacy_switch_exit_one(self):
        proc = run_cli("scan", "examples/legacy-switch.cfg")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 12 findings", proc.stdout)
        self.assertIn("[LOW] IOS-014", proc.stdout)

    def test_core_switch_exit_one(self):
        proc = run_cli("scan", "examples/core-switch.cfg")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 7 findings", proc.stdout)
        self.assertIn("IOS-015", proc.stdout)

    def test_clean_config_exits_zero(self):
        proc = run_cli("scan", "examples/clean.cfg")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No findings.", proc.stdout)

    def test_clean_config_with_min_severity_low_exits_zero(self):
        proc = run_cli("scan", "examples/clean.cfg", "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)

    def test_fail_on_alias_works(self):
        proc = run_cli("scan", "examples/telnet-snmp.cfg", "--fail-on", "critical")
        self.assertEqual(proc.returncode, 1)

    def medium_only_config(self, directory):
        clean = (EXAMPLES / "clean.cfg").read_text(encoding="utf-8")
        text = clean.replace("banner motd #Authorized access only. Activity is monitored.#\n", "")
        path = Path(directory) / "medium.cfg"
        path.write_text(text, encoding="utf-8")
        return path

    def test_min_severity_critical_on_medium_only_config_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("scan", str(self.medium_only_config(tmp)), "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("IOS-012", proc.stdout)

    def test_min_severity_medium_on_medium_only_config_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("scan", str(self.medium_only_config(tmp)), "--min-severity", "medium")
        self.assertEqual(proc.returncode, 1)

    def test_default_threshold_high_ignores_medium(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("scan", str(self.medium_only_config(tmp)))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("scanned 1 file, 1 finding", proc.stdout)
        self.assertIn("[MEDIUM] IOS-012", proc.stdout)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        proc = run_cli("scan", "examples", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "iosaudit")
        self.assertEqual(report["files_scanned"], 4)
        self.assertEqual(report["summary"]["total"], 31)
        self.assertEqual(len(report["findings"]), 31)

    def test_json_summary_counts(self):
        proc = run_cli("scan", "examples", "--format", "json")
        summary = json.loads(proc.stdout)["summary"]
        self.assertEqual(
            summary,
            {"total": 31, "critical": 5, "high": 12, "medium": 13, "low": 1},
        )

    def test_json_format_clean_config(self):
        proc = run_cli("scan", "examples/clean.cfg", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

    def test_json_finding_fields(self):
        proc = run_cli("scan", "examples/clean.cfg", "--format", "json")
        self.assertEqual(json.loads(proc.stdout)["findings"], [])

    def test_sarif_format_stdout(self):
        proc = run_cli("scan", "examples/telnet-snmp.cfg", "--format", "sarif")
        self.assertEqual(proc.returncode, 1)
        log = json.loads(proc.stdout)
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(len(log["runs"][0]["tool"]["driver"]["rules"]), 15)
        self.assertEqual(len(log["runs"][0]["results"]), 12)

    def test_sarif_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.sarif"
            proc = run_cli("scan", "examples", "--format", "sarif", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            log = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(len(log["runs"][0]["results"]), 31)

    def test_text_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.txt"
            proc = run_cli("scan", "examples/clean.cfg", "-o", str(out))
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            self.assertIn("No findings.", out.read_text(encoding="utf-8"))

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("scan", "examples/clean.cfg", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("scan", "examples", "--format", "xml")
        self.assertEqual(proc.returncode, 2)

    def test_sarif_clean_config_exits_zero(self):
        proc = run_cli("scan", "examples/clean.cfg", "--format", "sarif")
        self.assertEqual(proc.returncode, 0)
        log = json.loads(proc.stdout)
        self.assertEqual(log["runs"][0]["results"], [])


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_path_exits_two(self):
        proc = run_cli("scan", "examples/does-not-exist.cfg")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("iosaudit: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_empty_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.cfg"
            empty.write_text("  \n\n", encoding="utf-8")
            proc = run_cli("scan", str(empty))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("file is empty", proc.stderr)

    def test_invalid_utf8_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.cfg"
            bad.write_bytes(b"\xff\xfe\x00hostname\x80")
            proc = run_cli("scan", str(bad))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not valid UTF-8", proc.stderr)

    def test_empty_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no .cfg, .conf or .txt configuration files found", proc.stderr)

    def test_directory_with_only_json_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "x.json").write_text("{}", encoding="utf-8")
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no .cfg, .conf or .txt configuration files found", proc.stderr)


class DirectoryScanTests(unittest.TestCase):
    def test_txt_file_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.txt").write_text("ip http server\n", encoding="utf-8")
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("IOS-007", proc.stdout)

    def test_conf_file_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.conf").write_text("ip http server\n", encoding="utf-8")
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("IOS-007", proc.stdout)

    def test_uppercase_suffix_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "A.CFG").write_text("ip http server\n", encoding="utf-8")
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 1)

    def test_nested_directory_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            nested = Path(tmp) / "sub" / "deep"
            nested.mkdir(parents=True)
            (nested / "x.cfg").write_text("ip http server\n", encoding="utf-8")
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file", proc.stdout)

    def test_single_file_with_txt_extension_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "router.txt"
            path.write_text("hostname r1\n", encoding="utf-8")
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file", proc.stdout)

    def test_single_file_with_any_extension_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "router.backup"
            path.write_text("hostname r1\n", encoding="utf-8")
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file", proc.stdout)

    def test_non_config_file_in_directory_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "notes.md").write_text("ip http server", encoding="utf-8")
            (Path(tmp) / "a.cfg").write_text("hostname r1\n", encoding="utf-8")
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file", proc.stdout)

    def test_directory_mixed_clean_and_dirty(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = (EXAMPLES / "clean.cfg").read_text(encoding="utf-8")
            (Path(tmp) / "a.cfg").write_text(clean, encoding="utf-8")
            (Path(tmp) / "b.cfg").write_text("ip http server\n", encoding="utf-8")
            proc = run_cli("scan", tmp)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 2 files", proc.stdout)


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)

    def test_rules_command_has_fix_lines(self):
        proc = run_cli("rules")
        self.assertEqual(proc.stdout.count("Fix:"), 15)

    def test_rules_command_titles(self):
        proc = run_cli("rules")
        self.assertIn("VTY lines allow Telnet", proc.stdout)
        self.assertIn("Weak type 7 password encryption enabled", proc.stdout)


if __name__ == "__main__":
    unittest.main()
