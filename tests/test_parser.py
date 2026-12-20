"""Tests for the Cisco IOS-style configuration parser."""

import unittest

from iosaudit.parser import classify, parse_config
from support import config_for


class ClassifyTests(unittest.TestCase):
    def test_interface(self):
        self.assertEqual(classify("interface GigabitEthernet0/0"), "interface")

    def test_interface_short_name(self):
        self.assertEqual(classify("interface Gi0/1"), "interface")

    def test_line_vty(self):
        self.assertEqual(classify("line vty 0 4"), "line_vty")

    def test_line_con(self):
        self.assertEqual(classify("line con 0"), "line_con")

    def test_line_aux(self):
        self.assertEqual(classify("line aux 0"), "line_aux")

    def test_router(self):
        self.assertEqual(classify("router ospf 1"), "router")

    def test_global_enable(self):
        self.assertEqual(classify("enable secret 5 abc"), "global")

    def test_global_snmp(self):
        self.assertEqual(classify("snmp-server community public RO"), "global")

    def test_global_banner(self):
        self.assertEqual(classify("banner motd #hello#"), "global")

    def test_case_insensitive_classify(self):
        self.assertEqual(classify("INTERFACE Gi0/0"), "interface")
        self.assertEqual(classify("Line VTY 0 4"), "line_vty")


class EmptyAndCommentTests(unittest.TestCase):
    def test_empty_text_has_no_blocks(self):
        config = parse_config("")
        self.assertEqual(config.blocks, ())
        self.assertIsNone(config.hostname)

    def test_whitespace_only_has_no_blocks(self):
        self.assertEqual(config_for("   \n\t\n  \n").blocks, ())

    def test_comment_lines_are_ignored(self):
        config = config_for("!\n! comment\nhostname r1\n!\n")
        self.assertEqual(len(config.blocks), 1)
        self.assertEqual(config.blocks[0].header, "hostname r1")

    def test_exclamation_after_command_is_not_a_comment(self):
        config = config_for("banner motd #No access!#\n")
        self.assertEqual(config.blocks[0].header, "banner motd #No access!#")

    def test_label_is_stored(self):
        self.assertEqual(parse_config("hostname r1\n", "x.cfg").label, "x.cfg")

    def test_default_label(self):
        self.assertEqual(parse_config("hostname r1\n").label, "config")


class HostnameTests(unittest.TestCase):
    def test_hostname_parsed(self):
        self.assertEqual(config_for("hostname edge-rtr-01\n").hostname, "edge-rtr-01")

    def test_hostname_case_insensitive_keyword(self):
        self.assertEqual(config_for("Hostname CoreSW\n").hostname, "CoreSW")

    def test_hostname_missing(self):
        self.assertIsNone(config_for("enable secret 5 abc\n").hostname)

    def test_hostname_empty_argument(self):
        self.assertIsNone(config_for("hostname\n").hostname)

    def test_first_hostname_wins(self):
        config = config_for("hostname first\nhostname second\n")
        self.assertEqual(config.hostname, "first")


class BlockParsingTests(unittest.TestCase):
    def test_interface_block_collects_children(self):
        config = config_for(
            "interface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n"
        )
        self.assertEqual(len(config.blocks), 1)
        block = config.blocks[0]
        self.assertEqual(block.kind, "interface")
        self.assertEqual(block.header, "interface Gi0/0")
        self.assertEqual([c.text for c in block.lines], ["ip address 10.0.0.1 255.255.255.0", "no shutdown"])

    def test_interface_child_line_numbers(self):
        config = config_for("!\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n")
        block = config.blocks[0]
        self.assertEqual(block.line_no, 2)
        self.assertEqual(block.lines[0].line_no, 3)

    def test_interface_child_indent(self):
        config = config_for("interface Gi0/0\n   description test\n")
        self.assertEqual(config.blocks[0].lines[0].indent, 3)

    def test_tab_indent_is_counted(self):
        config = config_for("interface Gi0/0\n\tdescription test\n")
        self.assertEqual(config.blocks[0].lines[0].indent, 1)

    def test_line_vty_block(self):
        config = config_for("line vty 0 4\n transport input ssh\n")
        block = config.blocks[0]
        self.assertEqual(block.kind, "line_vty")
        self.assertEqual([c.text for c in block.lines], ["transport input ssh"])

    def test_line_con_block(self):
        config = config_for("line con 0\n exec-timeout 5 0\n")
        self.assertEqual(config.blocks[0].kind, "line_con")

    def test_line_aux_block(self):
        config = config_for("line aux 0\n exec-timeout 5 0\n")
        self.assertEqual(config.blocks[0].kind, "line_aux")

    def test_router_block(self):
        config = config_for("router ospf 1\n network 10.0.0.0 0.0.0.255 area 0\n")
        block = config.blocks[0]
        self.assertEqual(block.kind, "router")
        self.assertEqual(len(block.lines), 1)

    def test_global_command_has_no_children(self):
        config = config_for("enable secret 5 abc\n")
        self.assertEqual(config.blocks[0].kind, "global")
        self.assertEqual(config.blocks[0].lines, ())

    def test_global_command_flushes_previous_block(self):
        config = config_for("interface Gi0/0\n description x\nenable secret 5 abc\n")
        self.assertEqual([b.kind for b in config.blocks], ["interface", "global"])
        self.assertEqual(len(config.blocks[0].lines), 1)

    def test_multiple_blocks_keep_order(self):
        config = config_for(
            "line con 0\nline vty 0 4\nline vty 5 15\ninterface Gi0/0\n"
        )
        self.assertEqual(
            [b.kind for b in config.blocks],
            ["line_con", "line_vty", "line_vty", "interface"],
        )

    def test_multiple_global_commands(self):
        config = config_for("hostname r1\nservice password-encryption\nend\n")
        self.assertEqual(len(config.blocks), 3)
        self.assertEqual([b.header for b in config.blocks], ["hostname r1", "service password-encryption", "end"])

    def test_indented_line_without_block_becomes_global(self):
        config = config_for("  enable secret 5 abc\n")
        self.assertEqual(config.blocks[0].kind, "global")
        self.assertEqual(config.blocks[0].header, "enable secret 5 abc")
        self.assertEqual(config.blocks[0].line_no, 1)

    def test_block_without_children(self):
        config = config_for("interface Gi0/0\nline vty 0 4\n")
        self.assertEqual(len(config.blocks), 2)
        self.assertEqual(config.blocks[0].lines, ())

    def test_whitespace_is_collapsed_in_header(self):
        config = config_for("interface    Gi0/0\n")
        self.assertEqual(config.blocks[0].header, "interface Gi0/0")

    def test_whitespace_is_collapsed_in_child(self):
        config = config_for("interface Gi0/0\n   ip   address   10.0.0.1   255.255.255.0\n")
        self.assertEqual(config.blocks[0].lines[0].text, "ip address 10.0.0.1 255.255.255.0")

    def test_case_is_preserved_in_header(self):
        config = config_for("interface GigabitEthernet0/0\n")
        self.assertEqual(config.blocks[0].header, "interface GigabitEthernet0/0")

    def test_comment_between_children(self):
        config = config_for("interface Gi0/0\n description x\n!\n no shutdown\n")
        self.assertEqual(len(config.blocks[0].lines), 2)

    def test_line_numbers_with_blank_and_comment_lines(self):
        config = config_for("\n!\nhostname r1\n\n!\ninterface Gi0/0\n no shutdown\n")
        self.assertEqual(config.blocks[0].line_no, 3)
        self.assertEqual(config.blocks[1].line_no, 6)
        self.assertEqual(config.blocks[1].lines[0].line_no, 7)


class BannerParsingTests(unittest.TestCase):
    def test_single_line_banner(self):
        config = config_for("banner motd #Authorized access only.#\n")
        self.assertEqual(len(config.blocks), 1)
        self.assertEqual(config.blocks[0].kind, "global")
        self.assertEqual(config.blocks[0].header, "banner motd #Authorized access only.#")

    def test_banner_line_number(self):
        config = config_for("hostname r1\nbanner motd #Hello#\n")
        self.assertEqual(config.blocks[1].line_no, 2)

    def test_multiline_banner_with_hash_delimiter(self):
        text = "banner motd #\nUnauthorized access is prohibited.\n#\nhostname r1\n"
        config = config_for(text)
        self.assertEqual(len(config.blocks), 2)
        self.assertTrue(config.blocks[0].header.startswith("banner motd #"))
        self.assertIn("Unauthorized access is prohibited.", config.blocks[0].header)
        self.assertEqual(config.blocks[1].header, "hostname r1")

    def test_multiline_banner_with_caret_delimiter(self):
        text = "banner motd ^C\nAuthorized use only.\n^C\nline vty 0 4\n transport input ssh\n"
        config = config_for(text)
        self.assertEqual([b.kind for b in config.blocks], ["global", "line_vty"])
        self.assertIn("Authorized use only.", config.blocks[0].header)

    def test_single_line_caret_banner(self):
        config = config_for("banner login ^CWARNING^C\n")
        self.assertEqual(config.blocks[0].header, "banner login ^CWARNING^C")

    def test_banner_without_message(self):
        config = config_for("banner motd #\n")
        self.assertEqual(config.blocks[0].header, "banner motd #")

    def test_banner_without_delimiter(self):
        config = config_for("banner motd\n")
        self.assertEqual(config.blocks[0].header, "banner motd")

    def test_banner_text_is_collapsed(self):
        config = config_for("banner motd #No   access\nallowed#\n")
        self.assertEqual(config.blocks[0].header, "banner motd #No access allowed#")

    def test_banner_followed_by_block(self):
        text = "banner motd #Hi there#\nline con 0\n exec-timeout 5 0\n"
        config = config_for(text)
        self.assertEqual(len(config.blocks), 2)
        self.assertEqual(config.blocks[1].kind, "line_con")

    def test_banner_line_ending_at_eof(self):
        text = "banner motd #\nNo closing delimiter here\n"
        config = config_for(text)
        self.assertEqual(len(config.blocks), 1)


if __name__ == "__main__":
    unittest.main()
