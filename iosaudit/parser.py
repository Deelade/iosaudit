"""Parser for Cisco IOS-style plain text configuration files."""

from __future__ import annotations

from pathlib import Path

from .models import Config, ConfigBlock, ConfigError, ConfigLine

BLOCK_KINDS = ("interface", "line_vty", "line_con", "line_aux", "router")


def classify(header: str) -> str:
    """Return the block kind for one top-level command header."""
    low = header.lower()
    if low.startswith("interface "):
        return "interface"
    if low.startswith("line vty"):
        return "line_vty"
    if low.startswith("line con"):
        return "line_con"
    if low.startswith("line aux"):
        return "line_aux"
    if low.startswith("router "):
        return "router"
    return "global"


def _collapse(value: str) -> str:
    return " ".join(value.split())


def _banner(parts: list[str], lines: list[str], index: int) -> tuple[str, int]:
    """Join a banner command that may span several lines; return text and last index."""
    if len(parts) < 3 or not parts[2]:
        return _collapse(" ".join(parts)), index
    tail = parts[2]
    if len(tail) >= 2 and tail[0] == "^" and tail[1].isalpha():
        delimiter = tail[:2]
    else:
        delimiter = tail[0]
    body = tail[len(delimiter):]
    while delimiter not in body and index + 1 < len(lines):
        index += 1
        body += "\n" + lines[index].strip()
    return _collapse("banner " + parts[1] + " " + delimiter + body), index


def parse_config(text: str, label: str = "config") -> Config:
    """Parse configuration text into blocks of top-level commands and child lines."""
    lines = text.splitlines()
    blocks: list[ConfigBlock] = []
    current_header: str | None = None
    current_kind = "global"
    current_line_no = 0
    children: list[ConfigLine] = []

    def flush() -> None:
        nonlocal current_header, children
        if current_header is not None:
            blocks.append(
                ConfigBlock(
                    kind=current_kind,
                    header=current_header,
                    line_no=current_line_no,
                    lines=tuple(children),
                )
            )
        current_header = None
        children = []

    index = 0
    while index < len(lines):
        raw = lines[index]
        line_no = index + 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("!"):
            index += 1
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        if indent == 0 and stripped.lower().startswith("banner "):
            flush()
            header, index = _banner(stripped.split(None, 2), lines, index)
            blocks.append(ConfigBlock(kind="global", header=header, line_no=line_no))
            index += 1
            continue
        if indent == 0:
            header = _collapse(stripped)
            kind = classify(header)
            flush()
            if kind in BLOCK_KINDS:
                current_header = header
                current_kind = kind
                current_line_no = line_no
                children = []
            else:
                blocks.append(ConfigBlock(kind="global", header=header, line_no=line_no))
            index += 1
            continue
        child = ConfigLine(line_no=line_no, indent=indent, text=_collapse(stripped))
        if current_header is not None:
            children.append(child)
        else:
            blocks.append(
                ConfigBlock(kind="global", header=child.text, line_no=line_no)
            )
        index += 1
    flush()

    hostname: str | None = None
    for block in blocks:
        if block.kind == "global" and block.header.lower().startswith("hostname "):
            parts = block.header.split(None, 1)
            if len(parts) == 2 and parts[1].strip():
                hostname = parts[1].strip()
                break
    return Config(hostname=hostname, blocks=tuple(blocks), label=label)


def load_config_file(path: Path, label: str | None = None) -> Config:
    """Read and parse one configuration file."""
    label = label or path.as_posix()
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{label}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise ConfigError(
            f"{label}: cannot read file: {exc.strerror or exc}"
        ) from exc
    if not text.strip():
        raise ConfigError(f"{label}: file is empty")
    return parse_config(text, label)
