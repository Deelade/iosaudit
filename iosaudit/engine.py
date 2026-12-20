"""Configuration loading, scanning and result ordering."""

from __future__ import annotations

from pathlib import Path

from .models import ConfigError, SEVERITY_RANK, ScanResult
from .parser import load_config_file
from .rules import evaluate_config

CONFIG_SUFFIXES = (".cfg", ".conf", ".txt")


def scan_path(path: str | Path) -> ScanResult:
    """Scan one configuration file or every config file under a directory."""
    root = Path(path)
    if not root.exists():
        raise ConfigError(f"{root}: no such file or directory")

    if root.is_dir():
        files = sorted(
            (
                candidate
                for candidate in root.rglob("*")
                if candidate.is_file() and candidate.suffix.lower() in CONFIG_SUFFIXES
            ),
            key=lambda candidate: candidate.as_posix(),
        )
        if not files:
            raise ConfigError(
                f"{root}: no .cfg, .conf or .txt configuration files found"
            )
    else:
        files = [root]

    findings = []
    for file_path in files:
        label = file_path.as_posix()
        config = load_config_file(file_path, label)
        findings.extend(evaluate_config(config, label))

    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id)
    )
    return ScanResult(files_scanned=len(files), findings=tuple(findings))
