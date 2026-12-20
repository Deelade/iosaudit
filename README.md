# iosaudit

[![CI](https://github.com/Deelade/iosaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/iosaudit/actions/workflows/ci.yml)

Static security auditor for Cisco IOS-style router and switch configuration files. iosaudit reads a `show running-config` style text file, flags weak management and network settings with 15 rules (IOS-001 to IOS-015), and reports findings as text, JSON or SARIF 2.1.0. Written in Python 3.10+ with zero external dependencies.

## Why

Routers and switches are often the least-reviewed devices in a network. Telnet left enabled on VTY lines, default SNMP community strings, weak `enable password` secrets, missing AAA, no remote logging, no NTP and no login banner are common findings in real configuration audits. iosaudit gives you a fast, offline check on the configuration text, in a laptop terminal or in a CI job, before the config goes back on a device.

## How it works

1. **Parse** the configuration text into top-level blocks. `interface`, `line vty`, `line con`, `line aux` and `router` blocks collect their indented child lines. Comments (`!`), blank lines and whitespace are handled; multi-line `banner` commands are joined into one command. Line numbers are kept for every block and child line.
2. **Evaluate** the parsed configuration against the 15-rule catalog. Rules cover VTY transport and ACLs, enable passwords, SNMP communities and v3, HTTP management, logging, NTP, AAA, idle timeouts, banners, directed broadcasts and type 7 password encryption.
3. **Report** findings sorted by severity (critical, high, medium, low), then file, line and rule ID. Each finding has a rule ID, severity, file, line, context block, detail, evidence and a concrete fix.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m iosaudit scan PATH [--format text|json|sarif] [--min-severity critical|high|medium|low] [-o FILE]
python -m iosaudit rules
python -m iosaudit --version
```

`PATH` can be a single configuration file or a directory (searched recursively for `*.cfg`, `*.conf` and `*.txt`, sorted by path). `--fail-on` is accepted as an alias for `--min-severity`.

### Example: scan the bundled configurations

```
$ python -m iosaudit scan examples
iosaudit 1.0.0: scanned 4 files, 31 findings (critical 5, high 12, medium 13, low 1)

[CRITICAL] IOS-001 VTY lines allow Telnet - examples/core-switch.cfg line 20 (line vty 0 4)
  VTY lines allow Telnet (`transport input ssh telnet`).
  Evidence: transport_input=ssh telnet
  Fix: Set `transport input ssh` on every `line vty` block and remove Telnet from management access.

[CRITICAL] IOS-001 VTY lines allow Telnet - examples/legacy-switch.cfg line 12 (line vty 0 4)
  VTY lines allow Telnet (`transport input all`).
  Evidence: transport_input=all
  Fix: Set `transport input ssh` on every `line vty` block and remove Telnet from management access.

[CRITICAL] IOS-005 Default SNMP community string - examples/telnet-snmp.cfg line 6 (global)
  SNMP uses the default community string `public`.
  Evidence: community=public; access=RO
  Fix: Remove v1/v2c communities and move to SNMPv3 with `snmp-server group ... v3 priv`, or use a long random community string restricted by ACL.
...
```

That run exits with code `1` because findings at or above the default `--min-severity high` threshold exist.

### Bundled examples

| File | What it contains | Findings |
| --- | --- | --- |
| `examples/clean.cfg` | hardened baseline: SSH-only VTY with ACL and timeout, AAA, enable secret, SNMPv3 group and user, syslog, NTP, login banner | 0 |
| `examples/core-switch.cfg` | one VTY block with SSH and Telnet, custom SNMP community with RW, no AAA, no banner, directed broadcast on an interface, `exec-timeout 0 0` on console and `exec-timeout 15 0` on VTY | 7 (1 critical, 2 high, 4 medium) |
| `examples/legacy-switch.cfg` | `transport input all`, no access-class, yes weak enable password (type 7), `service password-encryption`, directed broadcast, no logging, NTP, AAA, banner or timeouts | 12 (1 critical, 4 high, 6 medium, 1 low) |
| `examples/telnet-snmp.cfg` | `public` RO and `private` RW SNMP communities, Telnet VTY, `ip http server`, `enable password`, no AAA, logging, NTP or banner | 12 (3 critical, 6 high, 3 medium) |

### Clean configuration

```
$ python -m iosaudit scan examples/clean.cfg
iosaudit 1.0.0: scanned 1 file, 0 findings (critical 0, high 0, medium 0, low 0)

No findings.
```

### Other formats

```
$ python -m iosaudit scan examples --format json
{
  "tool": "iosaudit",
  "version": "1.0.0",
  "files_scanned": 4,
  "summary": {
    "total": 31,
    "critical": 5,
    "high": 12,
    "medium": 13,
    "low": 1
  },
  "findings": [...]
}
```

One JSON finding looks like this:

```json
{
  "rule_id": "IOS-005",
  "severity": "critical",
  "file": "examples/telnet-snmp.cfg",
  "line": 6,
  "context": "global",
  "title": "Default SNMP community string",
  "detail": "SNMP uses the default community string `public`.",
  "remediation": "Remove v1/v2c communities and move to SNMPv3 with `snmp-server group ... v3 priv`, or use a long random community string restricted by ACL.",
  "evidence": {
    "community": "public",
    "access": "RO"
  }
}
```

`--format sarif` emits a SARIF 2.1.0 log with rule metadata (title, description, help text, `security-severity`, tags and default level) and one result per finding with file, start line and evidence properties. For `examples/telnet-snmp.cfg` it contains 15 rules and 12 results. Use `-o report.sarif` to write to a file instead of stdout.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed, no finding at or above `--min-severity` (default `high`) |
| `1` | Scan completed and at least one finding is at or above `--min-severity` |
| `2` | Usage or I/O error (missing path, empty file, invalid UTF-8, no config files in directory, bad output path) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| IOS-001 | critical | `line vty` block with `transport input telnet` or `all`, other non-SSH input, or no `transport input` command at all |
| IOS-002 | high | `line vty` block with no `access-class` command |
| IOS-003 | high | no `enable secret` and no `enable password` configured |
| IOS-004 | high | `enable password` configured while no `enable secret` exists (type 7 or plaintext; the value is redacted in evidence) |
| IOS-005 | critical | `snmp-server community public` or `private` (any case) |
| IOS-006 | medium | SNMP community strings exist and no `snmp-server group` or `snmp-server user` command contains `v3` |
| IOS-007 | high | `ip http server` enabled at global level |
| IOS-008 | high | no remote syslog host (`logging host <ipv4>` or legacy `logging <ipv4>`) |
| IOS-009 | medium | no `ntp server` command |
| IOS-010 | high | no `aaa new-model` command |
| IOS-011 | medium | `line con`, `line aux` or `line vty` block with no `exec-timeout`, a timeout of 0 (disabled), a value over 10 minutes, or a value that cannot be parsed |
| IOS-012 | medium | no `banner motd` or `banner login` command with at least 3 alphanumeric characters of message |
| IOS-013 | medium | `ip directed-broadcast` enabled globally or on any interface (including with an ACL argument) |
| IOS-014 | low | `service password-encryption` enabled (reversible type 7 encoding only) |
| IOS-015 | high | `snmp-server community ... RW` (custom community names are redacted in evidence) |

Every finding carries the rule ID, severity, file, line, context (the block header or `global`), plain detail, evidence and a concrete fix. Rules that check for missing global controls (IOS-003, IOS-008, IOS-009, IOS-010, IOS-012) report line 1 when the command is absent. Rules that evaluate `line` or `interface` blocks emit one finding per affected block or line.

## Project layout

```
iosaudit/
  __init__.py    version
  __main__.py    python -m iosaudit entry point
  models.py      Rule, ConfigLine, ConfigBlock, Config, Finding, ScanResult, ConfigError
  parser.py      IOS-style block parser, banner joining, file loading
  rules.py       rule catalog and configuration evaluation
  engine.py      path and directory scanning, result ordering
  formats.py     text, JSON and SARIF 2.1.0 renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (282 tests)
examples/        four sample configurations
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 282 tests and covers every rule (positive, negative, evidence, line number and context), parser behaviour (blocks, comments, whitespace, line numbers, single-line and multi-line banners, unterminated banners), all three output formats, SARIF rule metadata and result mapping, directory scanning and every CLI exit code. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Static text checks only. iosaudit never connects to a device and does not replace a full configuration review.
- Text parsing assumes the usual indented `show running-config` layout. An unindented subcommand is treated as a top-level command.
- ACL contents are not evaluated. IOS-002 only checks that `access-class` exists.
- AAA method lists, TACACS+/RADIUS reachability, SNMP ACLs and VRF context are not checked.
- The strength of an `enable secret` hash is not checked. Any non-empty `enable secret` satisfies IOS-003 and IOS-004.
- IOS-008 matches IPv4 syslog hosts only. A `logging host` with a hostname is reported as missing.
- The banner parser takes the first delimiter it sees (`#`, `^C` and similar) and joins lines until the delimiter appears again.
- Cisco NX-OS, ASA, IOS-XR and Junos syntax variants are not handled.
- Rule thresholds (10-minute timeout, 3-character banner) are fixed and not configurable.

## License

MIT. See [LICENSE](LICENSE).
