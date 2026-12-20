"""Detection rules for Cisco IOS-style configurations."""

from __future__ import annotations

import re

from .models import Config, Finding, Rule

RULES: tuple[Rule, ...] = (
    Rule(
        id="IOS-001",
        title="VTY lines allow Telnet",
        severity="critical",
        description=(
            "The VTY block accepts Telnet (`transport input telnet`, `all`, another "
            "non-SSH protocol) or has no `transport input` command, which older IOS "
            "versions default to Telnet. Telnet sends credentials in clear text."
        ),
        remediation=(
            "Set `transport input ssh` on every `line vty` block and remove Telnet "
            "from management access."
        ),
        security_severity="9.0",
        tags=("security", "network", "management", "cleartext"),
    ),
    Rule(
        id="IOS-002",
        title="VTY lines missing access-class",
        severity="high",
        description=(
            "A `line vty` block has no `access-class ... in` command, so any host "
            "that can reach the device may attempt management login."
        ),
        remediation=(
            "Restrict management sources with a standard ACL and apply it with "
            "`access-class MGMT-IN in` on every VTY line."
        ),
        security_severity="8.0",
        tags=("security", "network", "management", "access-control"),
    ),
    Rule(
        id="IOS-003",
        title="No enable secret",
        severity="high",
        description=(
            "No `enable secret` is configured for privileged EXEC mode, so the "
            "device has no strong shared secret protecting enable access."
        ),
        remediation=(
            "Configure `enable secret` with a strong password (a password hash such "
            "as type 8 or 9 on modern IOS) and remove any `enable password`."
        ),
        security_severity="8.0",
        tags=("security", "authentication", "passwords"),
    ),
    Rule(
        id="IOS-004",
        title="Weak enable password without enable secret",
        severity="high",
        description=(
            "The configuration uses `enable password` and has no `enable secret`. "
            "Type 7 encoding is reversible and plaintext passwords are worse."
        ),
        remediation=(
            "Replace `enable password` with `enable secret` using a strong password, "
            "and add `service password-encryption` only as a secondary measure."
        ),
        security_severity="8.0",
        tags=("security", "authentication", "passwords"),
    ),
    Rule(
        id="IOS-005",
        title="Default SNMP community string",
        severity="critical",
        description=(
            "An SNMP community is set to a default name (`public` or `private`), "
            "which is the first thing a scanner tries."
        ),
        remediation=(
            "Remove v1/v2c communities and move to SNMPv3 with `snmp-server group "
            "... v3 priv`, or use a long random community string restricted by ACL."
        ),
        security_severity="9.0",
        tags=("security", "snmp", "defaults"),
    ),
    Rule(
        id="IOS-006",
        title="SNMP configured without v3",
        severity="medium",
        description=(
            "SNMP community strings are configured but no SNMPv3 group or user is "
            "present, so management traffic can use weak v1/v2c authentication."
        ),
        remediation=(
            "Configure an SNMPv3 group and user with auth and privacy, then remove "
            "the v1/v2c community strings."
        ),
        security_severity="5.5",
        tags=("security", "snmp", "crypto"),
    ),
    Rule(
        id="IOS-007",
        title="HTTP management server enabled",
        severity="high",
        description=(
            "`ip http server` enables the plain HTTP management server, which sends "
            "credentials and configuration traffic without encryption."
        ),
        remediation=(
            "Disable it with `no ip http server` and use `ip http secure-server` "
            "(HTTPS) with local authentication if web management is required."
        ),
        security_severity="8.0",
        tags=("security", "management", "cleartext"),
    ),
    Rule(
        id="IOS-008",
        title="No remote logging host",
        severity="high",
        description=(
            "No remote syslog server is configured (`logging host <ip>`), so logs "
            "stay on the device and can be lost or erased by an attacker."
        ),
        remediation=(
            "Configure `logging host <collector-ip>` and a dedicated management VRF "
            "or source interface so logs leave the device."
        ),
        security_severity="8.0",
        tags=("security", "logging", "monitoring"),
    ),
    Rule(
        id="IOS-009",
        title="No NTP server",
        severity="medium",
        description=(
            "No NTP server is configured, so log timestamps and certificate checks "
            "can drift and make incident timelines unreliable."
        ),
        remediation=(
            "Configure at least two `ntp server` sources, preferably with NTP "
            "authentication keys."
        ),
        security_severity="5.0",
        tags=("security", "time", "logging"),
    ),
    Rule(
        id="IOS-010",
        title="AAA is not enabled",
        severity="high",
        description=(
            "`aaa new-model` is not configured, so login authentication, command "
            "authorization and accounting are not centrally managed."
        ),
        remediation=(
            "Enable `aaa new-model` and configure login authentication, exec "
            "authorization and accounting with a TACACS+ or RADIUS server."
        ),
        security_severity="8.0",
        tags=("security", "aaa", "authentication"),
    ),
    Rule(
        id="IOS-011",
        title="Idle timeout missing or too long",
        severity="medium",
        description=(
            "A console, auxiliary or VTY line has no `exec-timeout`, sets it to 0 "
            "(never expire) or sets it longer than 10 minutes, so an unattended "
            "session stays open."
        ),
        remediation=(
            "Set `exec-timeout 5 0` (or another value of 10 minutes or less) on "
            "every `line con`, `line aux` and `line vty` block."
        ),
        security_severity="5.0",
        tags=("security", "management", "session"),
    ),
    Rule(
        id="IOS-012",
        title="Login banner missing",
        severity="medium",
        description=(
            "No `banner motd` or `banner login` with a warning message is configured, "
            "so unauthorized users have no written warning."
        ),
        remediation=(
            "Add `banner motd #Authorized access only. Activity is monitored.#` or "
            "a `banner login` message."
        ),
        security_severity="4.5",
        tags=("security", "management", "policy"),
    ),
    Rule(
        id="IOS-013",
        title="Directed broadcast enabled",
        severity="medium",
        description=(
            "`ip directed-broadcast` is enabled, which lets the device forward "
            "broadcast packets and can be abused as a Smurf amplifier."
        ),
        remediation=(
            "Disable it globally and on every interface with `no ip directed-broadcast`."
        ),
        security_severity="5.0",
        tags=("security", "network", "amplification"),
    ),
    Rule(
        id="IOS-014",
        title="Weak type 7 password encryption enabled",
        severity="low",
        description=(
            "`service password-encryption` is enabled. It only applies reversible "
            "type 7 encoding, which gives a false sense of password protection."
        ),
        remediation=(
            "Keep `service password-encryption` only as a secondary control and "
            "store secrets with strong hashes (enable secret, usernames with "
            "secret) or AAA."
        ),
        security_severity="3.0",
        tags=("security", "passwords", "weak-crypto"),
    ),
    Rule(
        id="IOS-015",
        title="SNMP community has read-write access",
        severity="high",
        description=(
            "An SNMP community string is granted `RW` access, so anyone with the "
            "string can change the device configuration over SNMP."
        ),
        remediation=(
            "Use read-only SNMPv3 users for monitoring and remove read-write "
            "community strings."
        ),
        security_severity="8.0",
        tags=("security", "snmp", "access-control"),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}
_RULE_ORDER: dict[str, int] = {rule.id: index for index, rule in enumerate(RULES)}

SNMP_SERVER = re.compile(r"(?i)^snmp-server community (\S+)(.*)$")
LOG_HOST = re.compile(
    r"(?i)^logging\s+(?:host\s+)?\d{1,3}(?:\.\d{1,3}){3}(?:\s|$)"
)
V3_COMMAND = re.compile(r"(?i)^snmp-server (?:group|user) .*\bv3\b")
BANNER = re.compile(r"(?i)^banner\s+(?:motd|login)\s+(.+)$")
ENABLE_SECRET = re.compile(r"(?i)^enable secret \S+")
ENABLE_PASSWORD = re.compile(r"(?i)^enable password \S+")
SNMP_V3_GROUP = re.compile(r"(?i)^snmp-server (?:group|user) ")


def _finding(
    rule_id: str,
    file: str,
    line: int,
    context: str,
    detail: str,
    evidence: dict[str, object],
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        line=line,
        context=context,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


def _access_text(tokens: list[str]) -> str:
    for token in tokens:
        if token.lower() in ("ro", "rw"):
            return token.upper()
    return "unset"


def _banner_has_message(header: str) -> bool:
    match = BANNER.match(header)
    if not match:
        return False
    rest = match.group(1)
    if len(rest) >= 2 and rest[0] == "^" and rest[1].isalpha():
        delimiter = rest[:2]
    else:
        delimiter = rest[0]
    body = rest[len(delimiter):]
    if body.endswith(delimiter):
        body = body[: -len(delimiter)]
    return len(re.sub(r"[^A-Za-z0-9]", "", body)) >= 3


def _timeout_is_safe(text: str) -> tuple[bool, str]:
    parts = text.split()
    if len(parts) < 2:
        return False, "missing value"
    try:
        minutes = int(parts[1])
        seconds = int(parts[2]) if len(parts) > 2 else 0
    except ValueError:
        return False, "invalid value"
    if minutes == 0:
        return False, "timeout disabled (0)"
    if minutes > 10 or (minutes == 10 and seconds > 0):
        return False, "timeout longer than 10 minutes"
    return True, "ok"


def evaluate_config(config: Config, file: str) -> list[Finding]:
    """Evaluate one parsed configuration and return findings in rule catalog order."""
    findings: list[Finding] = []
    blocks = config.blocks
    globals_ = [b for b in blocks if b.kind == "global"]

    # VTY and console line blocks: IOS-001, IOS-002 and IOS-011.
    for block in blocks:
        if block.kind not in ("line_vty", "line_con", "line_aux"):
            continue
        if block.kind == "line_vty":
            transport = next(
                (c for c in block.lines if c.text.lower().startswith("transport input")),
                None,
            )
            if transport is None:
                findings.append(
                    _finding(
                        "IOS-001",
                        file,
                        block.line_no,
                        block.header,
                        "VTY lines have no `transport input` command, so older IOS "
                        "versions accept Telnet logins.",
                        {"transport_input": "not set"},
                    )
                )
            else:
                tokens = transport.text.lower().split()[2:]
                safe = tokens == ["none"] or (
                    "ssh" in tokens and "telnet" not in tokens and "all" not in tokens
                )
                if not safe:
                    findings.append(
                        _finding(
                            "IOS-001",
                            file,
                            transport.line_no,
                            block.header,
                            f"VTY lines allow Telnet (`{transport.text}`).",
                            {"transport_input": " ".join(tokens) or "empty"},
                        )
                    )
            access = next(
                (c for c in block.lines if c.text.lower().startswith("access-class")),
                None,
            )
            if access is None:
                findings.append(
                    _finding(
                        "IOS-002",
                        file,
                        block.line_no,
                        block.header,
                        "VTY lines have no `access-class`, so management access is "
                        "not limited by an ACL.",
                        {"access_class": "not set"},
                    )
                )
        timeout = next(
            (c for c in block.lines if c.text.lower().startswith("exec-timeout")),
            None,
        )
        if timeout is None:
            findings.append(
                _finding(
                    "IOS-011",
                    file,
                    block.line_no,
                    block.header,
                    f"No `exec-timeout` on `{block.header}`; idle sessions stay open.",
                    {"exec_timeout": "not set"},
                )
            )
        else:
            safe, reason = _timeout_is_safe(timeout.text)
            if not safe:
                findings.append(
                    _finding(
                        "IOS-011",
                        file,
                        timeout.line_no,
                        block.header,
                        f"`{timeout.text}` on `{block.header}` is unsafe ({reason}).",
                        {"exec_timeout": timeout.text},
                    )
                )

    # IOS-003 and IOS-004: enable secret vs enable password.
    enable_secret = next(
        (b for b in globals_ if ENABLE_SECRET.match(b.header)), None
    )
    enable_password = next(
        (b for b in globals_ if ENABLE_PASSWORD.match(b.header)), None
    )
    if enable_secret is None:
        if enable_password is not None:
            findings.append(
                _finding(
                    "IOS-004",
                    file,
                    enable_password.line_no,
                    "global",
                    "Uses `enable password` without `enable secret`; type 7 and "
                    "plaintext passwords are weak.",
                    {"enable_password": "configured (value redacted)"},
                )
            )
        else:
            findings.append(
                _finding(
                    "IOS-003",
                    file,
                    1,
                    "global",
                    "No `enable secret` is configured for privileged EXEC mode.",
                    {"enable_secret": "not set"},
                )
            )

    # IOS-005, IOS-015 and IOS-006: SNMP.
    communities: list[tuple[object, str, list[str]]] = []
    for block in globals_:
        match = SNMP_SERVER.match(block.header)
        if not match:
            continue
        name = match.group(1)
        rest = match.group(2).split()
        communities.append((block, name, rest))
        if name.lower() in ("public", "private"):
            findings.append(
                _finding(
                    "IOS-005",
                    file,
                    block.line_no,
                    "global",
                    f"SNMP uses the default community string `{name.lower()}`.",
                    {"community": name.lower(), "access": _access_text(rest)},
                )
            )
        if any(token.lower() == "rw" for token in rest):
            shown = name.lower() if name.lower() in ("public", "private") else "redacted"
            findings.append(
                _finding(
                    "IOS-015",
                    file,
                    block.line_no,
                    "global",
                    "SNMP community grants read-write access to the device.",
                    {"community": shown, "access": "RW"},
                )
            )
    if communities:
        has_v3 = any(V3_COMMAND.match(b.header) for b in globals_)
        if not has_v3:
            first = communities[0][0]
            findings.append(
                _finding(
                    "IOS-006",
                    file,
                    first.line_no,
                    "global",
                    f"SNMP community strings are configured ({len(communities)} "
                    "found) with no SNMPv3 group or user.",
                    {"v3": "not configured", "communities": len(communities)},
                )
            )

    # IOS-007: plain HTTP management server.
    for block in globals_:
        low = block.header.lower()
        if low == "ip http server" or low.startswith("ip http server "):
            findings.append(
                _finding(
                    "IOS-007",
                    file,
                    block.line_no,
                    "global",
                    "The plain HTTP management server is enabled (`ip http server`).",
                    {"command": "ip http server"},
                )
            )

    # IOS-008: remote logging host.
    if not any(LOG_HOST.match(b.header) for b in globals_):
        findings.append(
            _finding(
                "IOS-008",
                file,
                1,
                "global",
                "No remote syslog host is configured (`logging host <ip>`).",
                {"logging_host": "not set"},
            )
        )

    # IOS-009: NTP server.
    if not any(b.header.lower().startswith("ntp server ") for b in globals_):
        findings.append(
            _finding(
                "IOS-009",
                file,
                1,
                "global",
                "No NTP server is configured, so log timestamps may drift.",
                {"ntp_server": "not set"},
            )
        )

    # IOS-010: AAA.
    if not any(b.header.lower() == "aaa new-model" for b in globals_):
        findings.append(
            _finding(
                "IOS-010",
                file,
                1,
                "global",
                "`aaa new-model` is not enabled; authentication and accounting are "
                "not centrally managed.",
                {"aaa_new_model": "not set"},
            )
        )

    # IOS-012: login banner.
    if not any(
        b.kind == "global" and _banner_has_message(b.header) for b in blocks
    ):
        findings.append(
            _finding(
                "IOS-012",
                file,
                1,
                "global",
                "No login banner (`banner motd` or `banner login`) with a message "
                "is configured.",
                {"banner": "missing or empty"},
            )
        )

    # IOS-013: directed broadcast.
    for block in blocks:
        if block.kind == "global":
            low = block.header.lower()
            if low == "ip directed-broadcast" or low.startswith("ip directed-broadcast "):
                findings.append(
                    _finding(
                        "IOS-013",
                        file,
                        block.line_no,
                        "global",
                        "`ip directed-broadcast` is enabled globally.",
                        {"command": "ip directed-broadcast"},
                    )
                )
        else:
            for child in block.lines:
                low = child.text.lower()
                if low == "ip directed-broadcast" or low.startswith(
                    "ip directed-broadcast "
                ):
                    findings.append(
                        _finding(
                            "IOS-013",
                            file,
                            child.line_no,
                            block.header,
                            f"`ip directed-broadcast` is enabled on {block.header}.",
                            {"interface": block.header},
                        )
                    )

    # IOS-014: weak type 7 password encryption.
    for block in globals_:
        if block.header.lower() == "service password-encryption":
            findings.append(
                _finding(
                    "IOS-014",
                    file,
                    block.line_no,
                    "global",
                    "`service password-encryption` only applies reversible type 7 "
                    "obfuscation to passwords.",
                    {"command": "service password-encryption"},
                )
            )

    findings.sort(key=lambda f: (_RULE_ORDER[f.rule_id], f.line, f.context))
    return findings
