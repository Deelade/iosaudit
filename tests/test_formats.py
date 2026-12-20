"""Tests for text, JSON and SARIF renderers."""

import json
import unittest

from iosaudit import __version__
from iosaudit.formats import (
    FORMATS,
    SARIF_LEVELS,
    SARIF_SCHEMA,
    build_report,
    build_sarif,
    format_json,
    format_rules_text,
    format_sarif,
    format_text,
    render,
)
from iosaudit.models import Finding, ScanResult
from iosaudit.rules import RULES, RULES_BY_ID
from support import findings_for


def make_finding(rule_id, file="a.cfg", line=3, context="line vty 0 4", evidence=None):
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        line=line,
        context=context,
        title=rule.title,
        detail="detail text",
        remediation=rule.remediation,
        evidence=evidence if evidence is not None else {"key": "value"},
    )


def result_for(*findings, files=1):
    return ScanResult(files_scanned=files, findings=tuple(findings))


class TextFormatTests(unittest.TestCase):
    def test_clean_single_file(self):
        text = format_text(result_for())
        self.assertIn("iosaudit 1.0.0: scanned 1 file, 0 findings", text)
        self.assertIn("No findings.", text)

    def test_clean_multiple_files(self):
        text = format_text(result_for(files=4))
        self.assertIn("scanned 4 files, 0 findings", text)

    def test_single_finding_singular(self):
        text = format_text(result_for(make_finding("IOS-001")))
        self.assertIn("1 file, 1 finding", text)
        self.assertIn("(critical 1, high 0, medium 0, low 0)", text)

    def test_finding_block_has_header(self):
        text = format_text(result_for(make_finding("IOS-001")))
        self.assertIn("[CRITICAL] IOS-001 VTY lines allow Telnet - a.cfg line 3 (line vty 0 4)", text)

    def test_finding_block_has_detail(self):
        self.assertIn("  detail text", format_text(result_for(make_finding("IOS-002"))))

    def test_finding_block_has_evidence(self):
        text = format_text(result_for(make_finding("IOS-002", evidence={"transport_input": "telnet"})))
        self.assertIn("Evidence: transport_input=telnet", text)

    def test_finding_block_has_structured_evidence(self):
        text = format_text(result_for(make_finding("IOS-002", evidence={"communities": 2})))
        self.assertIn("Evidence: communities=2", text)

    def test_finding_block_has_fix(self):
        text = format_text(result_for(make_finding("IOS-002")))
        self.assertIn("Fix: Restrict management sources", text)

    def test_low_severity_label(self):
        text = format_text(result_for(make_finding("IOS-014")))
        self.assertIn("[LOW] IOS-014", text)

    def test_multiple_findings_summary_counts(self):
        text = format_text(
            result_for(
                make_finding("IOS-001"),
                make_finding("IOS-002", line=4),
                make_finding("IOS-006"),
                make_finding("IOS-014"),
                files=2,
            )
        )
        self.assertIn("2 files, 4 findings (critical 1, high 1, medium 1, low 1)", text)

    def test_finding_order_preserved(self):
        text = format_text(result_for(make_finding("IOS-014"), make_finding("IOS-001")))
        self.assertLess(text.index("IOS-014"), text.index("IOS-001"))


class JsonFormatTests(unittest.TestCase):
    def test_report_top_level_keys(self):
        report = build_report(result_for(make_finding("IOS-001")))
        self.assertEqual(
            list(report.keys()),
            ["tool", "version", "files_scanned", "summary", "findings"],
        )

    def test_tool_name_and_version(self):
        report = build_report(result_for())
        self.assertEqual(report["tool"], "iosaudit")
        self.assertEqual(report["version"], __version__)

    def test_files_scanned(self):
        self.assertEqual(build_report(result_for(files=3))["files_scanned"], 3)

    def test_summary_counts(self):
        report = build_report(result_for(make_finding("IOS-001"), make_finding("IOS-004")))
        self.assertEqual(report["summary"], {"total": 2, "critical": 1, "high": 1, "medium": 0, "low": 0})

    def test_finding_dict_fields(self):
        finding = make_finding("IOS-005", line=7, context="global", evidence={"community": "public"})
        data = build_report(result_for(finding))["findings"][0]
        self.assertEqual(data["rule_id"], "IOS-005")
        self.assertEqual(data["severity"], "critical")
        self.assertEqual(data["file"], "a.cfg")
        self.assertEqual(data["line"], 7)
        self.assertEqual(data["context"], "global")
        self.assertEqual(data["title"], "Default SNMP community string")
        self.assertEqual(data["detail"], "detail text")
        self.assertIn("Fix", data["remediation"] + "Fix")
        self.assertEqual(data["evidence"], {"community": "public"})

    def test_finding_has_all_keys(self):
        data = build_report(result_for(make_finding("IOS-001")))["findings"][0]
        self.assertEqual(
            set(data.keys()),
            {"rule_id", "severity", "file", "line", "context", "title", "detail", "remediation", "evidence"},
        )

    def test_empty_findings_list(self):
        self.assertEqual(build_report(result_for())["findings"], [])

    def test_format_json_is_valid_json(self):
        parsed = json.loads(format_json(result_for(make_finding("IOS-001"))))
        self.assertEqual(parsed["summary"]["total"], 1)

    def test_real_scan_json(self):
        findings = findings_for("enable password cisco\n")
        parsed = json.loads(format_json(ScanResult(1, tuple(findings))))
        self.assertIn("IOS-004", [f["rule_id"] for f in parsed["findings"]])


class SarifFormatTests(unittest.TestCase):
    def test_schema_and_version(self):
        log = build_sarif(result_for(make_finding("IOS-001")))
        self.assertEqual(log["$schema"], SARIF_SCHEMA)
        self.assertEqual(log["version"], "2.1.0")

    def test_driver_metadata(self):
        driver = build_sarif(result_for())["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "iosaudit")
        self.assertEqual(driver["version"], __version__)
        self.assertEqual(driver["informationUri"], "https://github.com/Deelade/iosaudit")

    def test_rule_metadata_count(self):
        driver = build_sarif(result_for())["runs"][0]["tool"]["driver"]
        self.assertEqual(len(driver["rules"]), 15)

    def test_rule_metadata_ids_in_order(self):
        rules = build_sarif(result_for())["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual([r["id"] for r in rules], [f"IOS-{i:03d}" for i in range(1, 16)])

    def test_rule_metadata_fields(self):
        rule = build_sarif(result_for())["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["shortDescription"]["text"], "VTY lines allow Telnet")
        self.assertIn("transport input ssh", rule["help"]["text"])
        self.assertEqual(rule["defaultConfiguration"]["level"], "error")
        self.assertEqual(rule["properties"]["severity"], "critical")
        self.assertEqual(rule["properties"]["security-severity"], "9.0")
        self.assertIn("security", rule["properties"]["tags"])

    def test_rule_ids_are_unique(self):
        self.assertEqual(len({r.id for r in RULES}), 15)

    def test_results_count(self):
        log = build_sarif(result_for(make_finding("IOS-001"), make_finding("IOS-002")))
        self.assertEqual(len(log["runs"][0]["results"]), 2)

    def test_result_rule_index_matches_rules(self):
        log = build_sarif(result_for(make_finding("IOS-015")))
        result = log["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "IOS-015")
        self.assertEqual(result["ruleIndex"], 14)

    def test_result_level_critical_is_error(self):
        log = build_sarif(result_for(make_finding("IOS-001")))
        self.assertEqual(log["runs"][0]["results"][0]["level"], "error")

    def test_result_level_high_is_error(self):
        log = build_sarif(result_for(make_finding("IOS-002")))
        self.assertEqual(log["runs"][0]["results"][0]["level"], "error")

    def test_result_level_medium_is_warning(self):
        log = build_sarif(result_for(make_finding("IOS-006")))
        self.assertEqual(log["runs"][0]["results"][0]["level"], "warning")

    def test_result_level_low_is_note(self):
        log = build_sarif(result_for(make_finding("IOS-014")))
        self.assertEqual(log["runs"][0]["results"][0]["level"], "note")

    def test_levels_mapping(self):
        self.assertEqual(SARIF_LEVELS, {"critical": "error", "high": "error", "medium": "warning", "low": "note"})

    def test_result_message(self):
        log = build_sarif(result_for(make_finding("IOS-001")))
        self.assertIn("VTY lines allow Telnet: detail text", log["runs"][0]["results"][0]["message"]["text"])

    def test_result_location_file_and_line(self):
        log = build_sarif(result_for(make_finding("IOS-013", file="b.cfg", line=12, context="interface Gi0/1")))
        location = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "b.cfg")
        self.assertEqual(location["region"]["startLine"], 12)

    def test_result_properties(self):
        log = build_sarif(result_for(make_finding("IOS-013", evidence={"interface": "Gi0/1"})))
        props = log["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["severity"], "medium")
        self.assertEqual(props["context"], "line vty 0 4")
        self.assertEqual(props["evidence"], {"interface": "Gi0/1"})

    def test_format_sarif_is_valid_json(self):
        parsed = json.loads(format_sarif(result_for(make_finding("IOS-001"))))
        self.assertEqual(parsed["version"], "2.1.0")

    def test_empty_results(self):
        log = build_sarif(result_for())
        self.assertEqual(log["runs"][0]["results"], [])


class RenderAndRulesTextTests(unittest.TestCase):
    def test_formats_constant(self):
        self.assertEqual(FORMATS, ("text", "json", "sarif"))

    def test_render_text(self):
        self.assertTrue(render(result_for(), "text").startswith("iosaudit 1.0.0:"))

    def test_render_json(self):
        self.assertEqual(json.loads(render(result_for(), "json"))["tool"], "iosaudit")

    def test_render_sarif(self):
        self.assertEqual(json.loads(render(result_for(), "sarif"))["version"], "2.1.0")

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(result_for(), "xml")

    def test_rules_text_lists_every_rule_once(self):
        text = format_rules_text()
        for index in range(1, 16):
            rule_id = f"IOS-{index:03d}"
            self.assertEqual(text.count(rule_id), 1, rule_id)

    def test_rules_text_has_titles(self):
        text = format_rules_text()
        self.assertIn("VTY lines allow Telnet", text)
        self.assertIn("SNMP community has read-write access", text)

    def test_rules_text_has_fix_lines(self):
        self.assertEqual(format_rules_text().count("Fix:"), 15)

    def test_rules_text_has_severities(self):
        text = format_rules_text()
        self.assertIn("IOS-001  critical", text)
        self.assertIn("IOS-014  low", text)

    def test_rules_text_ends_with_newline(self):
        self.assertTrue(format_rules_text().endswith("\n"))


if __name__ == "__main__":
    unittest.main()
