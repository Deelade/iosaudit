"""Shared helpers for the iosaudit test suite."""

from iosaudit.parser import parse_config
from iosaudit.rules import evaluate_config


def findings_for(text, file="test.cfg"):
    """Parse configuration text and evaluate it against every rule."""
    return evaluate_config(parse_config(text, file), file)


def ids(findings):
    """Return the rule IDs of findings in order."""
    return [finding.rule_id for finding in findings]


def config_for(text, label="test.cfg"):
    """Parse configuration text."""
    return parse_config(text, label)
