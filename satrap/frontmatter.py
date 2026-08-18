"""A strict, dependency-free parser for the YAML *subset* used in agent frontmatter.

satrap ships no dependencies, so it cannot use PyYAML — and it should not want
to.  A full YAML parser silently accepts constructs that the agent runtimes
themselves do not, which would let satrap "understand" a definition the runtime
misreads.  Instead this module implements the documented subset and *reports*
anything outside it as a parse note, which becomes a finding rather than a
silent success.

Supported:

    key: scalar                # str / int / bool / null
    key: "quoted scalar"
    key: [a, b, c]             # inline flow sequence
    key:                       # block sequence
      - a
      - b
    # comment lines, and trailing comments outside quotes

Deliberately rejected (reported, never guessed): nested mappings, multi-line
scalars (``|`` / ``>``), anchors/aliases, and flow mappings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

DELIMITER = "---"


class FrontmatterError(ValueError):
    """Raised when the document has no parsable frontmatter block at all."""


@dataclass
class Frontmatter:
    data: dict[str, Any] = field(default_factory=dict)
    body: str = ""
    notes: list[str] = field(default_factory=list)
    key_lines: dict[str, int] = field(default_factory=dict)


def split_frontmatter(text: str) -> tuple[list[str], str]:
    """Split a document into (frontmatter lines, body).

    Raises :class:`FrontmatterError` if the leading ``---`` fence is missing or
    unterminated — both are conditions the runtime would also choke on.
    """
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    idx = 0
    while idx < len(lines) and lines[idx].strip() == "":
        idx += 1
    if idx >= len(lines) or lines[idx].strip() != DELIMITER:
        raise FrontmatterError("document does not start with a '---' frontmatter fence")
    start = idx + 1
    for end in range(start, len(lines)):
        if lines[end].strip() == DELIMITER:
            return lines[start:end], "\n".join(lines[end + 1 :])
    raise FrontmatterError("frontmatter fence opened but never closed")


def _strip_comment(value: str) -> str:
    """Remove a trailing ``#`` comment that is not inside quotes."""
    out: list[str] = []
    quote: str | None = None
    prev_space = True
    for ch in value:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            prev_space = False
            continue
        if ch == "#" and prev_space:
            break
        out.append(ch)
        prev_space = ch.isspace()
    return "".join(out).strip()


def _parse_scalar(value: str) -> Any:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    lowered = text.lower()
    if lowered in ("null", "~", ""):
        return None
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if _looks_int(text):
        return int(text)
    return text


def _looks_int(text: str) -> bool:
    body = text[1:] if text[:1] in "+-" else text
    return bool(body) and body.isdigit()


def _parse_flow_sequence(value: str, notes: list[str], lineno: int) -> list[Any]:
    inner = value.strip()[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    for ch in inner:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
            continue
        if ch == ",":
            items.append("".join(buf))
            buf = []
            continue
        if ch in "[]{}":
            notes.append(f"line {lineno}: nested flow collections are not supported")
            continue
        buf.append(ch)
    items.append("".join(buf))
    if quote:
        notes.append(f"line {lineno}: unterminated quote in flow sequence")
    return [_parse_scalar(i) for i in items if i.strip() != ""]


def parse(text: str) -> Frontmatter:
    """Parse a frontmatter document. Never raises for in-block oddities."""
    lines, body = split_frontmatter(text)
    fm = Frontmatter(body=body)
    pending_key: str | None = None

    for offset, raw_line in enumerate(lines):
        lineno = offset + 2  # 1-based, accounting for the opening fence
        if raw_line.strip() == "" or raw_line.lstrip().startswith("#"):
            continue

        stripped = raw_line.strip()

        # Block sequence item belonging to the previous key.
        if stripped.startswith("- "):
            if pending_key is None:
                fm.notes.append(f"line {lineno}: sequence item with no owning key")
                continue
            item = _parse_scalar(_strip_comment(stripped[2:]))
            existing = fm.data.get(pending_key)
            if isinstance(existing, list):
                existing.append(item)
            else:
                fm.data[pending_key] = [item]
            continue

        if raw_line[:1].isspace():
            fm.notes.append(
                f"line {lineno}: indented mapping is outside the supported subset "
                f"(nested maps are not parsed): {stripped[:60]!r}"
            )
            continue

        if ":" not in stripped:
            fm.notes.append(f"line {lineno}: line is not a 'key: value' pair: {stripped[:60]!r}")
            continue

        key, _, rest = stripped.partition(":")
        key = key.strip()
        if not key:
            fm.notes.append(f"line {lineno}: empty key")
            continue
        if key in fm.data:
            fm.notes.append(f"line {lineno}: duplicate key {key!r}; last value wins")

        value = _strip_comment(rest)
        fm.key_lines[key] = lineno

        if value == "":
            # Either a block sequence follows, or the value is genuinely empty.
            fm.data[key] = None
            pending_key = key
            continue

        pending_key = None
        if value in ("|", ">", "|-", ">-"):
            fm.notes.append(
                f"line {lineno}: multi-line scalar for {key!r} is outside the supported subset"
            )
            fm.data[key] = ""
            continue
        if value.startswith("[") and value.endswith("]"):
            fm.data[key] = _parse_flow_sequence(value, fm.notes, lineno)
            continue
        if value.startswith("{"):
            fm.notes.append(
                f"line {lineno}: flow mapping for {key!r} is outside the supported subset"
            )
            fm.data[key] = {}
            continue
        if value.startswith("&") or value.startswith("*"):
            # '*' alone would be a legitimate wildcard tool value; only treat a
            # bare '*name' token as an alias.
            if value != "*" and value[1:2].isalpha():
                fm.notes.append(
                    f"line {lineno}: anchors/aliases are outside the supported subset"
                )
                fm.data[key] = None
                continue
        fm.data[key] = _parse_scalar(value)

    # A key that opened a block sequence but received no items stays None; that
    # is meaningful (an explicitly empty value) and is preserved as such.
    return fm


__all__ = ["Frontmatter", "FrontmatterError", "parse", "split_frontmatter"]
