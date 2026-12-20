"""Tests for each detection rule and rule metadata."""

import json
import unittest

from iosaudit.models import SEVERITIES
from iosaudit.rules import RULES, RULES_BY_ID
from support import findings_for, ids

CLEAN = (
    "version 15.2\n"
    "hostname edge-rtr-01\n"
    "aaa new-model\n"
    "enable secret 5 $1$abc$xyz\n"
    "banner motd #Authorized access only.#\n"
    "logging host 10.10.0.20\n"
    "ntp server 192.0.2.123\n"
    "no ip http server\n"
    "snmp-server group NMS v3 priv\n"
    "interface Gi0/0\n"
    " no ip directed-broadcast\n"
    "line con 0\n"
    " exec-timeout 5 0\n"
    "line aux 0\n"
    " exec-timeout 5 0\n"
    "line vty 0 4\n"
    " access-class MGMT-IN in\n"
    " exec-timeout 5 0\n"
    " transport input ssh\n"
)


def count(findings, rule_id):
    return sum(1 for f in findings if f.rule_id == rule_id)


def one(findings, rule_id):
    matches = [f for f in findings if f.rule_id == rule_id]
    if len(matches) != 1:
        raise AssertionError(f"expected one {rule_id}, got {len(matches)}")
    return matches[0]


class RuleCatalogTests(unittest.TestCase):
    def test_rule_count(self):
        self.assertEqual(len(RULES), 15)

    def test_rule_ids(self):
        self.assertEqual([r.id for r in RULES], [f"IOS-{i:03d}" for i in range(1, 16)])

    def test_rule_ids_unique(self):
        self.assertEqual(len({r.id for r in RULES}), 15)

    def test_severities_are_valid(self):
        for rule in RULES:
            self.assertIn(rule.severity, SEVERITIES, rule.id)

    def test_titles_and_descriptions_non_empty(self):
        for rule in RULES:
            self.assertTrue(rule.title.strip(), rule.id)
            self.assertTrue(rule.description.strip(), rule.id)

    def test_remediations_non_empty(self):
        for rule in RULES:
            self.assertTrue(rule.remediation.strip(), rule.id)

    def test_tags_non_empty(self):
        for rule in RULES:
            self.assertTrue(rule.tags, rule.id)
            self.assertIn("security", rule.tags, rule.id)

    def test_security_severity_is_numeric_string(self):
        for rule in RULES:
            self.assertAlmostEqual(float(rule.security_severity), float(rule.security_severity), msg=rule.id)

    def test_rules_by_id_matches_catalog(self):
        self.assertEqual(set(RULES_BY_ID), {r.id for r in RULES})


class EmptyConfigTests(unittest.TestCase):
    def test_empty_config_flags_missing_controls(self):
        self.assertEqual(ids(findings_for("")), ["IOS-003", "IOS-008", "IOS-009", "IOS-010", "IOS-012"])

    def test_empty_config_has_five_findings(self):
        self.assertEqual(len(findings_for("")), 5)


class CleanConfigTests(unittest.TestCase):
    def test_clean_config_has_no_findings(self):
        self.assertEqual(ids(findings_for(CLEAN)), [])

    def test_clean_config_summary_zero(self):
        findings = findings_for(CLEAN)
        self.assertEqual(len(findings), 0)

    def test_removing_aaa_flags_ios010(self):
        self.assertIn("IOS-010", ids(findings_for(CLEAN.replace("aaa new-model\n", ""))))

    def test_removing_logging_flags_ios008(self):
        self.assertIn("IOS-008", ids(findings_for(CLEAN.replace("logging host 10.10.0.20\n", ""))))

    def test_removing_ntp_flags_ios009(self):
        self.assertIn("IOS-009", ids(findings_for(CLEAN.replace("ntp server 192.0.2.123\n", ""))))

    def test_removing_banner_flags_ios012(self):
        self.assertIn("IOS-012", ids(findings_for(CLEAN.replace("banner motd #Authorized access only.#\n", ""))))

    def test_removing_secret_flags_ios003(self):
        self.assertIn("IOS-003", ids(findings_for(CLEAN.replace("enable secret 5 $1$abc$xyz\n", ""))))

    def test_changing_transport_flags_ios001(self):
        text = CLEAN.replace("transport input ssh", "transport input telnet")
        self.assertIn("IOS-001", ids(findings_for(text)))

    def test_removing_access_class_flags_ios002(self):
        text = CLEAN.replace(" access-class MGMT-IN in\n", "")
        self.assertIn("IOS-002", ids(findings_for(text)))

    def test_changing_timeout_flags_ios011(self):
        text = CLEAN.replace(" exec-timeout 5 0", " exec-timeout 0 0")
        self.assertIn("IOS-011", ids(findings_for(text)))

    def test_findings_sorted_by_rule_order(self):
        findings = findings_for("enable password cisco\nline vty 0 4\n transport input telnet\n")
        rule_ids = ids(findings)
        self.assertEqual(rule_ids, sorted(rule_ids))

    def test_every_finding_has_evidence(self):
        findings = findings_for("enable password cisco\nline vty 0 4\n transport input telnet\n")
        for finding in findings:
            self.assertIsInstance(finding.evidence, dict)
            self.assertTrue(finding.evidence, finding.rule_id)

    def test_every_finding_has_context(self):
        findings = findings_for("enable password cisco\nline vty 0 4\n transport input telnet\n")
        for finding in findings:
            self.assertTrue(finding.context, finding.rule_id)


class VtyTelnetTests(unittest.TestCase):
    def test_telnet_flagged(self):
        self.assertIn("IOS-001", ids(findings_for("line vty 0 4\n transport input telnet\n")))

    def test_all_flagged(self):
        self.assertIn("IOS-001", ids(findings_for("line vty 0 4\n transport input all\n")))

    def test_ssh_only_passes(self):
        self.assertNotIn("IOS-001", ids(findings_for("line vty 0 4\n transport input ssh\n")))

    def test_ssh_and_telnet_flagged(self):
        self.assertIn("IOS-001", ids(findings_for("line vty 0 4\n transport input ssh telnet\n")))

    def test_missing_transport_flagged(self):
        self.assertIn("IOS-001", ids(findings_for("line vty 0 4\n exec-timeout 5 0\n")))

    def test_none_passes(self):
        self.assertNotIn("IOS-001", ids(findings_for("line vty 0 4\n transport input none\n")))

    def test_empty_transport_flagged(self):
        self.assertIn("IOS-001", ids(findings_for("line vty 0 4\n transport input\n")))

    def test_evidence_tokens(self):
        finding = one(findings_for("line vty 0 4\n transport input telnet\n"), "IOS-001")
        self.assertEqual(finding.evidence, {"transport_input": "telnet"})

    def test_missing_evidence(self):
        finding = one(findings_for("line vty 0 4\n exec-timeout 5 0\n"), "IOS-001")
        self.assertEqual(finding.evidence, {"transport_input": "not set"})

    def test_context_is_vty_header(self):
        finding = one(findings_for("line vty 5 15\n transport input telnet\n"), "IOS-001")
        self.assertEqual(finding.context, "line vty 5 15")

    def test_line_number_points_to_transport(self):
        finding = one(findings_for("line vty 0 4\n exec-timeout 5 0\n transport input telnet\n"), "IOS-001")
        self.assertEqual(finding.line, 3)

    def test_two_vty_blocks_both_flagged(self):
        text = "line vty 0 4\n transport input telnet\nline vty 5 15\n transport input all\n"
        self.assertEqual(count(findings_for(text), "IOS-001"), 2)

    def test_severity_is_critical(self):
        finding = one(findings_for("line vty 0 4\n transport input telnet\n"), "IOS-001")
        self.assertEqual(finding.severity, "critical")


class VtyAccessClassTests(unittest.TestCase):
    def test_missing_access_class_flagged(self):
        self.assertIn("IOS-002", ids(findings_for("line vty 0 4\n transport input ssh\n")))

    def test_access_class_passes(self):
        self.assertNotIn("IOS-002", ids(findings_for("line vty 0 4\n access-class MGMT in\n transport input ssh\n")))

    def test_access_class_case_insensitive(self):
        self.assertNotIn("IOS-002", ids(findings_for("line vty 0 4\n Access-Class MGMT in\n transport input ssh\n")))

    def test_two_blocks_two_findings(self):
        text = "line vty 0 4\n transport input ssh\nline vty 5 15\n transport input ssh\n"
        self.assertEqual(count(findings_for(text), "IOS-002"), 2)

    def test_severity_is_high(self):
        finding = one(findings_for("line vty 0 4\n transport input ssh\n"), "IOS-002")
        self.assertEqual(finding.severity, "high")

    def test_evidence(self):
        finding = one(findings_for("line vty 0 4\n transport input ssh\n"), "IOS-002")
        self.assertEqual(finding.evidence, {"access_class": "not set"})

    def test_context(self):
        finding = one(findings_for("line vty 0 4\n transport input ssh\n"), "IOS-002")
        self.assertEqual(finding.context, "line vty 0 4")


class EnableSecretTests(unittest.TestCase):
    def test_no_secret_no_password_flags_003(self):
        found = ids(findings_for("hostname r1\n"))
        self.assertIn("IOS-003", found)
        self.assertNotIn("IOS-004", found)

    def test_enable_password_only_flags_004(self):
        found = ids(findings_for("enable password cisco\n"))
        self.assertNotIn("IOS-003", found)
        self.assertIn("IOS-004", found)

    def test_enable_secret_passes_both(self):
        found = ids(findings_for("enable secret 5 $1$abc$xyz\n"))
        self.assertNotIn("IOS-003", found)
        self.assertNotIn("IOS-004", found)

    def test_secret_and_password_passes(self):
        found = ids(findings_for("enable secret 5 $1$abc$xyz\nenable password cisco\n"))
        self.assertNotIn("IOS-003", found)
        self.assertNotIn("IOS-004", found)

    def test_secret_without_argument_is_ignored(self):
        found = ids(findings_for("enable secret\n"))
        self.assertIn("IOS-003", found)

    def test_type7_password_flags_004(self):
        found = ids(findings_for("enable password 7 0822455D0A16\n"))
        self.assertIn("IOS-004", found)

    def test_004_evidence_redacts_value(self):
        finding = one(findings_for("enable password cisco\n"), "IOS-004")
        self.assertNotIn("cisco", json.dumps(finding.evidence))

    def test_004_present_in_evidence(self):
        finding = one(findings_for("enable password cisco\n"), "IOS-004")
        self.assertIn("configured", finding.evidence["enable_password"])

    def test_004_severity(self):
        finding = one(findings_for("enable password cisco\n"), "IOS-004")
        self.assertEqual(finding.severity, "high")

    def test_004_line_number(self):
        finding = one(findings_for("hostname r1\nenable password cisco\n"), "IOS-004")
        self.assertEqual(finding.line, 2)

    def test_003_severity(self):
        finding = one(findings_for("hostname r1\n"), "IOS-003")
        self.assertEqual(finding.severity, "high")

    def test_003_context_global(self):
        finding = one(findings_for("hostname r1\n"), "IOS-003")
        self.assertEqual(finding.context, "global")

    def test_003_evidence(self):
        finding = one(findings_for("hostname r1\n"), "IOS-003")
        self.assertEqual(finding.evidence, {"enable_secret": "not set"})


class SnmpCommunityTests(unittest.TestCase):
    def test_public_flagged(self):
        self.assertIn("IOS-005", ids(findings_for("snmp-server community public RO\n")))

    def test_private_flagged(self):
        self.assertIn("IOS-005", ids(findings_for("snmp-server community private RO\n")))

    def test_uppercase_public_flagged(self):
        self.assertIn("IOS-005", ids(findings_for("snmp-server community PUBLIC RO\n")))

    def test_custom_community_not_flagged(self):
        self.assertNotIn("IOS-005", ids(findings_for("snmp-server community Str0ngNMS RO\n")))

    def test_evidence_public(self):
        finding = one(findings_for("snmp-server community public RO\n"), "IOS-005")
        self.assertEqual(finding.evidence, {"community": "public", "access": "RO"})

    def test_evidence_access_unset(self):
        finding = one(findings_for("snmp-server community public\n"), "IOS-005")
        self.assertEqual(finding.evidence["access"], "unset")

    def test_severity_is_critical(self):
        finding = one(findings_for("snmp-server community public RO\n"), "IOS-005")
        self.assertEqual(finding.severity, "critical")

    def test_two_default_communities_two_findings(self):
        text = "snmp-server community public RO\nsnmp-server community private RW\n"
        self.assertEqual(count(findings_for(text), "IOS-005"), 2)

    def test_line_number(self):
        finding = one(findings_for("hostname r1\nsnmp-server community public RO\n"), "IOS-005")
        self.assertEqual(finding.line, 2)


class SnmpReadWriteTests(unittest.TestCase):
    def test_custom_rw_flagged(self):
        self.assertIn("IOS-015", ids(findings_for("snmp-server community Str0ngNMS RW\n")))

    def test_custom_ro_not_flagged(self):
        self.assertNotIn("IOS-015", ids(findings_for("snmp-server community Str0ngNMS RO\n")))

    def test_public_rw_flags_both(self):
        found = ids(findings_for("snmp-server community public RW\n"))
        self.assertIn("IOS-005", found)
        self.assertIn("IOS-015", found)

    def test_custom_rw_community_redacted(self):
        finding = one(findings_for("snmp-server community Str0ngNMS RW\n"), "IOS-015")
        self.assertNotIn("Str0ngNMS", json.dumps(finding.evidence))
        self.assertEqual(finding.evidence["community"], "redacted")

    def test_public_rw_community_shown(self):
        finding = one(findings_for("snmp-server community public RW\n"), "IOS-015")
        self.assertEqual(finding.evidence["community"], "public")

    def test_severity_high(self):
        finding = one(findings_for("snmp-server community Str0ngNMS RW\n"), "IOS-015")
        self.assertEqual(finding.severity, "high")

    def test_line_number(self):
        finding = one(findings_for("hostname r1\nsnmp-server community Str0ngNMS RW\n"), "IOS-015")
        self.assertEqual(finding.line, 2)

    def test_rw_case_insensitive(self):
        self.assertIn("IOS-015", ids(findings_for("snmp-server community Str0ngNMS rw\n")))


class SnmpV3Tests(unittest.TestCase):
    def test_community_without_v3_flagged(self):
        self.assertIn("IOS-006", ids(findings_for("snmp-server community Str0ngNMS RO\n")))

    def test_v3_group_suppresses(self):
        text = "snmp-server community Str0ngNMS RO\nsnmp-server group NMS v3 priv\n"
        self.assertNotIn("IOS-006", ids(findings_for(text)))

    def test_v3_user_suppresses(self):
        text = "snmp-server community Str0ngNMS RO\nsnmp-server user nms NMS v3 auth sha abc\n"
        self.assertNotIn("IOS-006", ids(findings_for(text)))

    def test_no_community_not_flagged(self):
        self.assertNotIn("IOS-006", ids(findings_for("hostname r1\n")))

    def test_group_without_v3_still_flagged(self):
        text = "snmp-server community Str0ngNMS RO\nsnmp-server group NMS\n"
        self.assertIn("IOS-006", ids(findings_for(text)))

    def test_evidence_counts_communities(self):
        text = "snmp-server community public RO\nsnmp-server community private RO\n"
        finding = one(findings_for(text), "IOS-006")
        self.assertEqual(finding.evidence, {"v3": "not configured", "communities": 2})

    def test_severity_medium(self):
        finding = one(findings_for("snmp-server community Str0ngNMS RO\n"), "IOS-006")
        self.assertEqual(finding.severity, "medium")

    def test_line_number_is_first_community(self):
        finding = one(findings_for("hostname r1\nsnmp-server community Str0ngNMS RO\n"), "IOS-006")
        self.assertEqual(finding.line, 2)


class HttpServerTests(unittest.TestCase):
    def test_http_server_flagged(self):
        self.assertIn("IOS-007", ids(findings_for("ip http server\n")))

    def test_no_http_server_not_flagged(self):
        self.assertNotIn("IOS-007", ids(findings_for("no ip http server\n")))

    def test_http_secure_server_not_flagged(self):
        self.assertNotIn("IOS-007", ids(findings_for("ip http secure-server\n")))

    def test_interface_child_not_flagged(self):
        self.assertNotIn("IOS-007", ids(findings_for("interface Gi0/0\n ip http server\n")))

    def test_severity_high(self):
        finding = one(findings_for("ip http server\n"), "IOS-007")
        self.assertEqual(finding.severity, "high")

    def test_line_number(self):
        finding = one(findings_for("hostname r1\nip http server\n"), "IOS-007")
        self.assertEqual(finding.line, 2)


class LoggingHostTests(unittest.TestCase):
    def test_missing_logging_host_flagged(self):
        self.assertIn("IOS-008", ids(findings_for("hostname r1\n")))

    def test_logging_host_ip_passes(self):
        self.assertNotIn("IOS-008", ids(findings_for("logging host 10.10.0.20\n")))

    def test_legacy_logging_ip_passes(self):
        self.assertNotIn("IOS-008", ids(findings_for("logging 10.10.0.20\n")))

    def test_logging_buffered_only_flagged(self):
        self.assertIn("IOS-008", ids(findings_for("logging buffered 16384\n")))

    def test_logging_host_name_flagged(self):
        self.assertIn("IOS-008", ids(findings_for("logging host syslog.example.com\n")))

    def test_severity_high(self):
        finding = one(findings_for("hostname r1\n"), "IOS-008")
        self.assertEqual(finding.severity, "high")

    def test_evidence(self):
        finding = one(findings_for("hostname r1\n"), "IOS-008")
        self.assertEqual(finding.evidence, {"logging_host": "not set"})

    def test_line_is_one_when_missing(self):
        finding = one(findings_for("hostname r1\n"), "IOS-008")
        self.assertEqual(finding.line, 1)


class NtpTests(unittest.TestCase):
    def test_missing_ntp_flagged(self):
        self.assertIn("IOS-009", ids(findings_for("hostname r1\n")))

    def test_ntp_server_passes(self):
        self.assertNotIn("IOS-009", ids(findings_for("ntp server 192.0.2.123\n")))

    def test_ntp_master_only_flagged(self):
        self.assertIn("IOS-009", ids(findings_for("ntp master\n")))

    def test_severity_medium(self):
        finding = one(findings_for("hostname r1\n"), "IOS-009")
        self.assertEqual(finding.severity, "medium")

    def test_evidence(self):
        finding = one(findings_for("hostname r1\n"), "IOS-009")
        self.assertEqual(finding.evidence, {"ntp_server": "not set"})


class AaaTests(unittest.TestCase):
    def test_missing_aaa_flagged(self):
        self.assertIn("IOS-010", ids(findings_for("hostname r1\n")))

    def test_aaa_new_model_passes(self):
        self.assertNotIn("IOS-010", ids(findings_for("aaa new-model\n")))

    def test_aaa_lines_without_new_model_flagged(self):
        self.assertIn("IOS-010", ids(findings_for("aaa authentication login default local\n")))

    def test_severity_high(self):
        finding = one(findings_for("hostname r1\n"), "IOS-010")
        self.assertEqual(finding.severity, "high")

    def test_evidence(self):
        finding = one(findings_for("hostname r1\n"), "IOS-010")
        self.assertEqual(finding.evidence, {"aaa_new_model": "not set"})


class ExecTimeoutTests(unittest.TestCase):
    def test_missing_vty_timeout_flagged(self):
        self.assertIn("IOS-011", ids(findings_for("line vty 0 4\n transport input ssh\n")))

    def test_missing_con_timeout_flagged(self):
        self.assertIn("IOS-011", ids(findings_for("line con 0\n")))

    def test_missing_aux_timeout_flagged(self):
        self.assertIn("IOS-011", ids(findings_for("line aux 0\n")))

    def test_timeout_5_0_passes(self):
        self.assertNotIn("IOS-011", ids(findings_for("line con 0\n exec-timeout 5 0\n")))

    def test_timeout_10_0_passes(self):
        self.assertNotIn("IOS-011", ids(findings_for("line con 0\n exec-timeout 10 0\n")))

    def test_timeout_without_seconds_passes(self):
        self.assertNotIn("IOS-011", ids(findings_for("line con 0\n exec-timeout 5\n")))

    def test_timeout_10_1_flagged(self):
        self.assertIn("IOS-011", ids(findings_for("line con 0\n exec-timeout 10 1\n")))

    def test_timeout_15_0_flagged(self):
        self.assertIn("IOS-011", ids(findings_for("line con 0\n exec-timeout 15 0\n")))

    def test_timeout_zero_flagged(self):
        self.assertIn("IOS-011", ids(findings_for("line con 0\n exec-timeout 0 0\n")))

    def test_timeout_without_value_flagged(self):
        self.assertIn("IOS-011", ids(findings_for("line con 0\n exec-timeout\n")))

    def test_timeout_non_numeric_flagged(self):
        self.assertIn("IOS-011", ids(findings_for("line con 0\n exec-timeout soon\n")))

    def test_severity_medium(self):
        finding = one(findings_for("line con 0\n exec-timeout 0 0\n"), "IOS-011")
        self.assertEqual(finding.severity, "medium")

    def test_evidence_for_value(self):
        finding = one(findings_for("line con 0\n exec-timeout 0 0\n"), "IOS-011")
        self.assertEqual(finding.evidence, {"exec_timeout": "exec-timeout 0 0"})

    def test_evidence_for_missing(self):
        finding = one(findings_for("line con 0\n"), "IOS-011")
        self.assertEqual(finding.evidence, {"exec_timeout": "not set"})

    def test_context_is_header(self):
        finding = one(findings_for("line con 0\n"), "IOS-011")
        self.assertEqual(finding.context, "line con 0")

    def test_three_lines_all_missing(self):
        text = "line con 0\nline aux 0\nline vty 0 4\n"
        self.assertEqual(count(findings_for(text), "IOS-011"), 3)

    def test_timeout_line_number(self):
        finding = one(findings_for("line con 0\n exec-timeout 0 0\n"), "IOS-011")
        self.assertEqual(finding.line, 2)


class BannerTests(unittest.TestCase):
    def test_missing_banner_flagged(self):
        self.assertIn("IOS-012", ids(findings_for("hostname r1\n")))

    def test_motd_passes(self):
        self.assertNotIn("IOS-012", ids(findings_for("banner motd #Authorized access only.#\n")))

    def test_login_banner_passes(self):
        self.assertNotIn("IOS-012", ids(findings_for("banner login #WARNING: private system#\n")))

    def test_empty_banner_flagged(self):
        self.assertIn("IOS-012", ids(findings_for("banner motd #\n")))

    def test_exec_banner_only_flagged(self):
        self.assertIn("IOS-012", ids(findings_for("banner exec #Maintenance window#\n")))

    def test_short_body_flagged(self):
        self.assertIn("IOS-012", ids(findings_for("banner motd #ab#\n")))

    def test_punctuation_only_flagged(self):
        self.assertIn("IOS-012", ids(findings_for("banner motd #!!!#\n")))

    def test_multiline_caret_banner_passes(self):
        text = "banner motd ^C\nAuthorized use only.\n^C\n"
        self.assertNotIn("IOS-012", ids(findings_for(text)))

    def test_severity_medium(self):
        finding = one(findings_for("hostname r1\n"), "IOS-012")
        self.assertEqual(finding.severity, "medium")

    def test_evidence(self):
        finding = one(findings_for("hostname r1\n"), "IOS-012")
        self.assertEqual(finding.evidence, {"banner": "missing or empty"})


class DirectedBroadcastTests(unittest.TestCase):
    def test_interface_directed_broadcast_flagged(self):
        text = "interface Gi0/0\n ip directed-broadcast\n"
        self.assertIn("IOS-013", ids(findings_for(text)))

    def test_no_directed_broadcast_passes(self):
        text = "interface Gi0/0\n no ip directed-broadcast\n"
        self.assertNotIn("IOS-013", ids(findings_for(text)))

    def test_global_directed_broadcast_flagged(self):
        self.assertIn("IOS-013", ids(findings_for("ip directed-broadcast\n")))

    def test_interface_acl_arg_flagged(self):
        text = "interface Gi0/0\n ip directed-broadcast 101\n"
        self.assertIn("IOS-013", ids(findings_for(text)))

    def test_interface_context(self):
        finding = one(findings_for("interface Gi0/0\n ip directed-broadcast\n"), "IOS-013")
        self.assertEqual(finding.context, "interface Gi0/0")

    def test_global_context(self):
        finding = one(findings_for("ip directed-broadcast\n"), "IOS-013")
        self.assertEqual(finding.context, "global")

    def test_severity_medium(self):
        finding = one(findings_for("ip directed-broadcast\n"), "IOS-013")
        self.assertEqual(finding.severity, "medium")

    def test_child_line_number(self):
        finding = one(findings_for("interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n ip directed-broadcast\n"), "IOS-013")
        self.assertEqual(finding.line, 3)


class PasswordEncryptionTests(unittest.TestCase):
    def test_service_password_encryption_flagged(self):
        self.assertIn("IOS-014", ids(findings_for("service password-encryption\n")))

    def test_no_service_password_encryption_passes(self):
        self.assertNotIn("IOS-014", ids(findings_for("no service password-encryption\n")))

    def test_severity_low(self):
        finding = one(findings_for("service password-encryption\n"), "IOS-014")
        self.assertEqual(finding.severity, "low")

    def test_line_number(self):
        finding = one(findings_for("hostname r1\nservice password-encryption\n"), "IOS-014")
        self.assertEqual(finding.line, 2)


if __name__ == "__main__":
    unittest.main()
