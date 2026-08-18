"""Corpus loading: turn a directory of agent definitions into a typed model.

Two dialects are supported, because the delegation plane is not owned by one
framework:

* **Markdown + frontmatter** (``reviewer.md``) — the coding-agent subagent
  format: YAML frontmatter over a system-prompt body.
* **JSON** (``reviewer.json``) — a framework-neutral manifest, which is how
  handoff-style SDKs and A2A-facing delegatees are more naturally expressed.

Both normalise onto :class:`~satrap.model.AgentDef`.  Loading never raises for
a malformed *definition*: parse problems become notes attached to the agent and
surface as ``DC``-family findings.  Only an unreadable or structurally invalid
*corpus* raises.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from . import frontmatter as fm
from .model import (
    AgentDef,
    Posture,
    PostureError,
    RootDef,
    Scope,
    ScopeError,
    ToolPattern,
    parse_posture,
    parse_scope,
)
from .taxonomy import Taxonomy

CONFIG_NAME = "corpus.json"

#: Frontmatter keys satrap understands.  Anything else is reported (DC02), and
#: anything else that is a near-miss for one of these is reported louder
#: (DC01), because a typo'd restriction key fails *open*.
KNOWN_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "description",
        "tools",
        "disallowedTools",
        "model",
        "permissionMode",
        "skills",
        "mcpServers",
        "hooks",
        "effort",
        "maxTurns",
        "isolation",
        "delegatesTo",
        "handoffs",
        "returnContract",
        "endpoint",
    }
)

#: Keys whose whole purpose is to *restrict*.  A typo here is a silent
#: fail-open, which is why they are scored separately.
RESTRICTION_KEYS: frozenset[str] = frozenset(
    {"tools", "disallowedTools", "permissionMode", "delegatesTo", "returnContract"}
)

RETURN_CONTRACTS = ("raw", "attributed")


class CorpusError(Exception):
    """Raised when the corpus itself cannot be loaded."""


@dataclass
class Corpus:
    root: RootDef
    agents: list[AgentDef]
    taxonomy: Taxonomy
    base: Path
    notes: list[str] = field(default_factory=list)

    @property
    def universe(self) -> frozenset[str]:
        """Every tool name observed anywhere, including names nobody defines.

        Used for reporting and for the DC03 "this tool does not exist" check.
        It is deliberately *not* the set a wildcard expands over — see
        :attr:`grantable`.
        """
        seen: set[str] = {t for t in self.taxonomy.tools if not t.endswith("*")}
        for pat in self.root.tools:
            if not pat.universal and pat.prefix is None:
                seen.add(pat.head)
        for a in self.agents:
            for group in (a.tools, a.disallowed):
                for pat in group or ():
                    if not pat.universal and pat.prefix is None:
                        seen.add(pat.head)
        return frozenset(seen)

    @property
    def grantable(self) -> frozenset[str]:
        """The tools a wildcard grant can actually confer.

        A misspelled tool name appears in :attr:`universe` so that DC03 can
        report it, but it is not a capability any runtime can hand out — and
        letting ``tools: "*"`` materialise a typo would put a nonexistent tool
        into an agent's effective authority and then into the findings that
        quote it. Wildcards therefore expand only over tools the taxonomy
        recognises, plus MCP-style names, which are server-defined and
        unbounded by construction.
        """
        return frozenset(
            t
            for t in self.universe
            if self.taxonomy.facts(t).classified or t.startswith("mcp__")
        )


# --------------------------------------------------------------------------
# scalar coercion helpers
# --------------------------------------------------------------------------


def _as_pattern_list(value: Any) -> list[ToolPattern] | None:
    """Coerce a ``tools``-shaped value into patterns. ``None`` means inherit."""
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        parts = [p.strip() for p in text.split(",")] if "," in text else [text]
        return [ToolPattern.parse(p) for p in parts if p]
    if isinstance(value, list):
        return [ToolPattern.parse(str(v)) for v in value if str(v).strip()]
    return [ToolPattern.parse(str(value))]


def _as_name_list(value: Any) -> list[str] | None:
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        return [p.strip() for p in text.split(",") if p.strip()]
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value)]


def edit_distance(a: str, b: str) -> int:
    """Plain Levenshtein — used only for near-miss key/tool detection."""
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def nearest_known_key(key: str) -> tuple[str, int] | None:
    """Closest known frontmatter key within edit distance 3 (case/underscore-insensitive)."""
    norm = key.replace("_", "").replace("-", "").lower()
    best: tuple[str, int] | None = None
    for known in KNOWN_KEYS:
        d = edit_distance(norm, known.replace("_", "").lower())
        if d <= 3 and (best is None or d < best[1]):
            best = (known, d)
    return best


# --------------------------------------------------------------------------
# agent definition construction
# --------------------------------------------------------------------------


def _build_agent(
    data: dict[str, Any],
    *,
    scope: Scope,
    source: str,
    project_dir: str,
    plugin: str | None,
    fallback_name: str,
    notes: Sequence[str] = (),
) -> AgentDef:
    parse_notes = list(notes)

    raw_name = data.get("name")
    name = str(raw_name).strip() if raw_name not in (None, "") else ""
    if not name:
        name = fallback_name
        parse_notes.append("definition declares no 'name'; falling back to the file stem")
    elif name != fallback_name:
        parse_notes.append(
            f"declared name {name!r} differs from file stem {fallback_name!r}"
        )

    posture: Posture | None = None
    posture_raw = data.get("permissionMode")
    if posture_raw not in (None, ""):
        try:
            posture = parse_posture(str(posture_raw))
        except PostureError as exc:
            parse_notes.append(str(exc))

    contract = str(data.get("returnContract") or "raw").strip().lower()
    if contract not in RETURN_CONTRACTS:
        parse_notes.append(
            f"unrecognised returnContract {contract!r}; treating the return channel as 'raw'"
        )
        contract = "raw"

    delegates = _as_name_list(data.get("delegatesTo"))
    if delegates is None:
        delegates = _as_name_list(data.get("handoffs"))

    unknown = [k for k in data.keys() if k not in KNOWN_KEYS]

    endpoint = data.get("endpoint")

    return AgentDef(
        name=name,
        scope=scope,
        source=source,
        description=str(data.get("description") or "").strip(),
        tools=_as_pattern_list(data.get("tools")),
        disallowed=_as_pattern_list(data.get("disallowedTools")),
        permission_mode=posture,
        permission_mode_raw=None if posture_raw in (None, "") else str(posture_raw),
        delegates_to=delegates,
        return_contract=contract,
        endpoint=str(endpoint).strip() if endpoint else None,
        project_dir=project_dir,
        plugin=plugin,
        unknown_keys=sorted(unknown),
        parse_notes=parse_notes,
        raw_keys=dict(data),
    )


def load_agent_file(
    path: Path, *, scope: Scope, project_dir: str = ".", plugin: str | None = None,
    base: Path | None = None,
) -> AgentDef:
    """Load one agent definition (``.md`` or ``.json``)."""
    rel = str(path.relative_to(base)) if base else str(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CorpusError(f"cannot read agent definition {path}: {exc}") from exc

    if path.suffix.lower() == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return _build_agent(
                {},
                scope=scope,
                source=rel,
                project_dir=project_dir,
                plugin=plugin,
                fallback_name=path.stem,
                notes=[f"definition is not valid JSON: {exc}"],
            )
        if not isinstance(data, dict):
            return _build_agent(
                {},
                scope=scope,
                source=rel,
                project_dir=project_dir,
                plugin=plugin,
                fallback_name=path.stem,
                notes=["JSON definition must be an object"],
            )
        return _build_agent(
            data,
            scope=scope,
            source=rel,
            project_dir=project_dir,
            plugin=plugin,
            fallback_name=path.stem,
        )

    try:
        parsed = fm.parse(text)
    except fm.FrontmatterError as exc:
        return _build_agent(
            {},
            scope=scope,
            source=rel,
            project_dir=project_dir,
            plugin=plugin,
            fallback_name=path.stem,
            notes=[str(exc)],
        )
    return _build_agent(
        parsed.data,
        scope=scope,
        source=rel,
        project_dir=project_dir,
        plugin=plugin,
        fallback_name=path.stem,
        notes=parsed.notes,
    )


# --------------------------------------------------------------------------
# corpus discovery
# --------------------------------------------------------------------------

AGENT_SUFFIXES = (".md", ".json")


def _infer_scope(rel_parts: Sequence[str]) -> tuple[Scope, str | None]:
    lowered = [p.lower() for p in rel_parts]
    if "plugins" in lowered:
        i = lowered.index("plugins")
        plugin = rel_parts[i + 1] if i + 1 < len(rel_parts) else None
        return Scope.PLUGIN, plugin
    for marker, scope in (
        ("managed", Scope.MANAGED),
        ("cli", Scope.CLI),
        ("user", Scope.USER),
    ):
        if marker in lowered:
            return scope, None
    return Scope.PROJECT, None


def _project_dir_of(rel_parts: Sequence[str]) -> str:
    """The directory an agent definition governs, for nearest-wins resolution."""
    parts = list(rel_parts)
    for anchor in (".claude", "agents"):
        if anchor in parts:
            parts = parts[: parts.index(anchor)]
            break
    else:
        parts = parts[:-1]
    return "/".join(parts) if parts else "."


def discover_agents(base: Path) -> list[AgentDef]:
    """Walk a directory tree and load every agent definition it contains."""
    found: list[AgentDef] = []
    for path in sorted(base.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in AGENT_SUFFIXES:
            continue
        rel_parts = path.relative_to(base).parts
        if CONFIG_NAME in rel_parts or path.name == CONFIG_NAME:
            continue
        if "agents" not in [p.lower() for p in rel_parts]:
            continue
        scope, plugin = _infer_scope(rel_parts)
        found.append(
            load_agent_file(
                path,
                scope=scope,
                project_dir=_project_dir_of(rel_parts),
                plugin=plugin,
                base=base,
            )
        )
    return found


DEFAULT_ROOT_TOOLS = ["Read", "Glob", "Grep", "Edit", "Write", "Bash", "Task", "WebFetch"]


def _load_root(spec: Any, notes: list[str]) -> RootDef:
    if spec is None:
        notes.append(
            "corpus declares no root principal; assuming the default coding-agent "
            "tool set at posture 'default'"
        )
        return RootDef(tools=[ToolPattern.parse(t) for t in DEFAULT_ROOT_TOOLS])
    if not isinstance(spec, dict):
        raise CorpusError("'root' must be an object")
    tools = _as_pattern_list(spec.get("tools"))
    if tools is None:
        notes.append("root declares no tools; assuming the default coding-agent tool set")
        tools = [ToolPattern.parse(t) for t in DEFAULT_ROOT_TOOLS]
    posture = Posture.DEFAULT
    raw = spec.get("permissionMode")
    if raw not in (None, ""):
        try:
            posture = parse_posture(str(raw))
        except PostureError as exc:
            raise CorpusError(f"root: {exc}") from exc
    return RootDef(tools=tools, permission_mode=posture, delegates_to=_as_name_list(spec.get("delegatesTo")))


def load_corpus(target: str | Path) -> Corpus:
    """Load a corpus from a directory (with or without a ``corpus.json``)."""
    base = Path(target)
    if not base.exists():
        raise CorpusError(f"corpus path does not exist: {base}")
    if not base.is_dir():
        raise CorpusError(f"corpus path is not a directory: {base}")

    notes: list[str] = []
    config_path = base / CONFIG_NAME
    config: dict[str, Any] = {}
    if config_path.is_file():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise CorpusError(f"{CONFIG_NAME} is not valid JSON: {exc}") from exc
        except OSError as exc:
            raise CorpusError(f"cannot read {config_path}: {exc}") from exc
        if not isinstance(config, dict):
            raise CorpusError(f"{CONFIG_NAME} must be a JSON object")

    root = _load_root(config.get("root"), notes)

    taxonomy = Taxonomy.default()
    tax_rel = config.get("taxonomy")
    if tax_rel:
        taxonomy = Taxonomy.load(base / str(tax_rel))

    agents: list[AgentDef] = []
    scopes = config.get("scopes")
    if scopes is None:
        agents = discover_agents(base)
        if not agents:
            notes.append(f"no agent definitions found under {base}")
    else:
        if not isinstance(scopes, list):
            raise CorpusError("'scopes' must be a list")
        for entry in scopes:
            if not isinstance(entry, dict):
                raise CorpusError("each 'scopes' entry must be an object")
            try:
                scope = parse_scope(str(entry.get("scope", "project")))
            except ScopeError as exc:
                raise CorpusError(str(exc)) from exc
            rel = str(entry.get("path", ""))
            directory = base / rel
            if not directory.is_dir():
                raise CorpusError(f"scope path does not exist: {directory}")
            plugin = entry.get("plugin")
            project_dir = str(entry.get("dir", "."))
            for path in sorted(directory.iterdir()):
                if path.is_file() and path.suffix.lower() in AGENT_SUFFIXES:
                    agents.append(
                        load_agent_file(
                            path,
                            scope=scope,
                            project_dir=project_dir,
                            plugin=str(plugin) if plugin else None,
                            base=base,
                        )
                    )

    return Corpus(root=root, agents=agents, taxonomy=taxonomy, base=base, notes=notes)


__all__ = [
    "Corpus",
    "CorpusError",
    "KNOWN_KEYS",
    "RESTRICTION_KEYS",
    "discover_agents",
    "edit_distance",
    "load_agent_file",
    "load_corpus",
    "nearest_known_key",
]
