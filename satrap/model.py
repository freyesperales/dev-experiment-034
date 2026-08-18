"""Core data model for satrap.

The central abstraction is :class:`Authority` — a point on a *two-axis lattice*:

    authority = (capabilities, consent posture)

Axis 1 (``caps``) is the set of tool identifiers an agent may invoke.
Axis 2 (``posture``) is how much human consent the agent must obtain before
an invocation actually runs.

Existing delegation-security tooling compares axis 1 only ("the child's tool
list is a subset of the parent's, therefore this is least privilege").  That
comparison is unsound: a child holding the *same* tools under a wider consent
posture is strictly more authorised than its parent, because the set of tool
calls that will actually execute without a human in the loop has grown.

Ordering is the product order:

    a <= b   iff   a.caps <= b.caps  and  a.posture <= b.posture

which is a partial order, not a total one — two authorities can be
incomparable (more tools, stricter posture).  Escalation across a delegation
edge is defined as ``not (child <= parent)``, which correctly catches
incomparable children as well as strictly-greater ones.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from enum import IntEnum
from typing import Iterable, Mapping, Sequence

# --------------------------------------------------------------------------
# Axis 2: consent posture
# --------------------------------------------------------------------------


class Posture(IntEnum):
    """Consent posture, ordered from most to least restrictive.

    The names follow the coding-agent convention (``plan`` / ``default`` /
    ``acceptEdits`` / ``bypassPermissions``).  The ordering is the security
    ordering: a higher value means *fewer* tool calls are stopped for human
    review, i.e. more authority.
    """

    PLAN = 0
    DEFAULT = 1
    ACCEPT_EDITS = 2
    BYPASS = 3

    @property
    def label(self) -> str:
        return _POSTURE_LABELS[self]


_POSTURE_LABELS: dict[Posture, str] = {
    Posture.PLAN: "plan",
    Posture.DEFAULT: "default",
    Posture.ACCEPT_EDITS: "acceptEdits",
    Posture.BYPASS: "bypassPermissions",
}

_POSTURE_ALIASES: dict[str, Posture] = {
    "plan": Posture.PLAN,
    "planmode": Posture.PLAN,
    "default": Posture.DEFAULT,
    "ask": Posture.DEFAULT,
    "normal": Posture.DEFAULT,
    "acceptedits": Posture.ACCEPT_EDITS,
    "accept_edits": Posture.ACCEPT_EDITS,
    "autoedit": Posture.ACCEPT_EDITS,
    "bypasspermissions": Posture.BYPASS,
    "bypass": Posture.BYPASS,
    "yolo": Posture.BYPASS,
    "dangerously-skip-permissions": Posture.BYPASS,
}


class PostureError(ValueError):
    """Raised when a declared permission mode is not recognised."""


def parse_posture(raw: str) -> Posture:
    """Map a declared permission-mode string onto the posture lattice.

    Raises :class:`PostureError` for unknown values rather than silently
    defaulting — a permission mode we cannot interpret is exactly the kind of
    thing that must surface as a finding, never as a guess.
    """
    key = str(raw).strip().lower().replace(" ", "")
    if key in _POSTURE_ALIASES:
        return _POSTURE_ALIASES[key]
    raise PostureError(f"unrecognised permission mode: {raw!r}")


# --------------------------------------------------------------------------
# Axis 1: capability sets
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolPattern:
    """A declared tool grant/denial, possibly a wildcard.

    Three shapes are supported, matching what real agent definitions contain:

    ``*``                 the whole universe
    ``mcp__server__*``    a prefix wildcard
    ``Bash``              an exact tool name

    Argument-scoped grants (``Bash(git:*)``) are normalised to their tool head
    (``Bash``) and the argument scope is retained for reporting only.  satrap
    deliberately does not model argument languages: that is the subject of
    experiment 032 (warrant), and conflating the two would produce findings
    neither tool can defend.
    """

    raw: str
    head: str
    prefix: str | None
    universal: bool
    arg_scope: str | None

    @staticmethod
    def parse(raw: str) -> "ToolPattern":
        text = str(raw).strip()
        arg_scope: str | None = None
        m = re.match(r"^([^()]+)\((.*)\)$", text)
        if m:
            text, arg_scope = m.group(1).strip(), m.group(2).strip()
        if text == "*":
            return ToolPattern(raw, "*", None, True, arg_scope)
        if text.endswith("*"):
            return ToolPattern(raw, text[:-1], text[:-1], False, arg_scope)
        return ToolPattern(raw, text, None, False, arg_scope)

    def matches(self, tool: str) -> bool:
        if self.universal:
            return True
        if self.prefix is not None:
            return tool.startswith(self.prefix)
        return tool == self.head


def materialize(
    patterns: Sequence[ToolPattern] | None, universe: Iterable[str]
) -> frozenset[str]:
    """Expand declared patterns against the observed tool universe.

    All set algebra in satrap happens on materialised sets rather than on
    symbolic patterns.  This makes subset tests exact and witness extraction
    concrete (we can name the tool that was gained), at the cost of being
    *relative to the universe* — a documented assumption, see README.
    """
    if patterns is None:
        return frozenset()
    out: set[str] = set()
    for tool in universe:
        if any(p.matches(tool) for p in patterns):
            out.add(tool)
    # An exact pattern naming a tool outside the universe still materialises to
    # itself, so that "grants a tool nobody defines" stays visible downstream.
    for p in patterns:
        if not p.universal and p.prefix is None:
            out.add(p.head)
    return frozenset(out)


# --------------------------------------------------------------------------
# The lattice point
# --------------------------------------------------------------------------


@dataclass(frozen=True, order=False)
class Authority:
    """A point on the (capabilities x posture) lattice."""

    caps: frozenset[str] = frozenset()
    posture: Posture = Posture.DEFAULT

    def le(self, other: "Authority") -> bool:
        """Product order: no more tools *and* no wider consent posture."""
        return self.caps <= other.caps and self.posture <= other.posture

    def join(self, other: "Authority") -> "Authority":
        """Least upper bound — used to merge authority from several parents."""
        return Authority(self.caps | other.caps, Posture(max(self.posture, other.posture)))

    def escalates_over(self, parent: "Authority") -> bool:
        return not self.le(parent)

    def gained_caps(self, parent: "Authority") -> frozenset[str]:
        return frozenset(self.caps - parent.caps)

    def gained_posture(self, parent: "Authority") -> bool:
        return self.posture > parent.posture

    def describe(self) -> str:
        caps = ", ".join(sorted(self.caps)) if self.caps else "(none)"
        return f"posture={self.posture.label} caps={{{caps}}}"


# --------------------------------------------------------------------------
# Scopes
# --------------------------------------------------------------------------


class Scope(IntEnum):
    """Definition scopes, ordered by resolution precedence (higher wins).

    Precedence follows the documented coding-agent order:
    managed > cli > project (nearest working directory first) > user > plugin.
    """

    PLUGIN = 0
    USER = 1
    PROJECT = 2
    CLI = 3
    MANAGED = 4

    @property
    def label(self) -> str:
        return self.name.lower()


_SCOPE_ALIASES = {s.label: s for s in Scope}


class ScopeError(ValueError):
    """Raised when a corpus declares an unknown scope."""


def parse_scope(raw: str) -> Scope:
    key = str(raw).strip().lower()
    if key in _SCOPE_ALIASES:
        return _SCOPE_ALIASES[key]
    raise ScopeError(f"unrecognised scope: {raw!r}")


#: Fields that a plugin-scope definition declares but which the runtime does
#: **not** apply.  This is real, documented behaviour and it is the mechanism
#: behind finding SC02: a plugin agent that declares ``permissionMode: plan``
#: does not actually run in plan mode, so its effective authority is wider
#: than its declaration reads.
PLUGIN_DROPPED_FIELDS = ("permissionMode", "hooks", "mcpServers")


# --------------------------------------------------------------------------
# Agent definitions
# --------------------------------------------------------------------------


@dataclass
class AgentDef:
    """One parsed agent definition, before any resolution."""

    name: str
    scope: Scope
    source: str
    description: str = ""
    tools: list[ToolPattern] | None = None          # None == "inherit"
    disallowed: list[ToolPattern] | None = None
    permission_mode: Posture | None = None          # None == "inherit"
    permission_mode_raw: str | None = None
    delegates_to: list[str] | None = None           # None == open delegation
    return_contract: str = "raw"                    # "raw" | "attributed"
    endpoint: str | None = None                     # set => remote / A2A delegatee
    project_dir: str = "."                          # for nearest-project resolution
    plugin: str | None = None
    unknown_keys: list[str] = field(default_factory=list)
    parse_notes: list[str] = field(default_factory=list)
    raw_keys: dict[str, object] = field(default_factory=dict)

    @property
    def key(self) -> str:
        """Identity used for scope resolution: the agent's routable name."""
        return self.name

    @property
    def qualified(self) -> str:
        return f"{self.name}@{self.scope.label}"

    @property
    def is_remote(self) -> bool:
        return bool(self.endpoint)

    def declared_authority(self, universe: Iterable[str]) -> Authority:
        """Authority as *written*, ignoring inheritance (unset == empty/default)."""
        caps = materialize(self.tools, universe) if self.tools is not None else frozenset()
        caps = caps - materialize(self.disallowed, universe)
        posture = self.permission_mode if self.permission_mode is not None else Posture.DEFAULT
        return Authority(caps, posture)

    def effective_permission_mode(self) -> Posture | None:
        """The permission mode the *runtime* applies (None == inherit).

        Plugin-scope definitions have their ``permissionMode`` silently
        dropped, so a declared value there does not take effect.
        """
        if self.scope is Scope.PLUGIN:
            return None
        return self.permission_mode

    def dropped_fields(self) -> list[str]:
        """Declared control fields the runtime discards at this scope."""
        if self.scope is not Scope.PLUGIN:
            return []
        return [f for f in PLUGIN_DROPPED_FIELDS if f in self.raw_keys]


@dataclass
class RootDef:
    """The top-level principal — the human-approved starting authority."""

    tools: list[ToolPattern]
    permission_mode: Posture = Posture.DEFAULT
    delegates_to: list[str] | None = None

    NAME = "__root__"

    def authority(self, universe: Iterable[str]) -> Authority:
        return Authority(materialize(self.tools, universe), self.permission_mode)


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name


_SEVERITY_ALIASES = {s.label.lower(): s for s in Severity}


def parse_severity(raw: str) -> Severity:
    key = str(raw).strip().lower()
    if key not in _SEVERITY_ALIASES:
        raise ValueError(f"unrecognised severity: {raw!r}")
    return _SEVERITY_ALIASES[key]


@dataclass
class Witness:
    """Machine-checkable evidence for a finding.

    Every authority/flow finding carries one, and every witness is re-verified
    against an independent replay of the delegation path before the finding is
    emitted (see :mod:`satrap.verify`).  A finding whose witness fails replay
    is suppressed, not reported.
    """

    path: list[str]
    claim: str
    detail: dict[str, object] = field(default_factory=dict)
    verified: bool = False

    def render_path(self) -> str:
        return " -> ".join(self.path)


@dataclass
class Finding:
    code: str
    severity: Severity
    title: str
    subject: str
    detail: str
    remediation: str
    witness: Witness | None = None
    source: str | None = None

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "code": self.code,
            "severity": self.severity.label,
            "title": self.title,
            "subject": self.subject,
            "detail": self.detail,
            "remediation": self.remediation,
        }
        if self.source:
            out["source"] = self.source
        if self.witness:
            out["witness"] = {
                "path": list(self.witness.path),
                "claim": self.witness.claim,
                "verified": self.witness.verified,
                **({"detail": self.witness.detail} if self.witness.detail else {}),
            }
        return out


__all__ = [
    "AgentDef",
    "Authority",
    "Finding",
    "Posture",
    "PostureError",
    "PLUGIN_DROPPED_FIELDS",
    "RootDef",
    "Scope",
    "ScopeError",
    "Severity",
    "ToolPattern",
    "Witness",
    "materialize",
    "parse_posture",
    "parse_scope",
    "parse_severity",
    "replace",
]
