"""Tool taxonomy: what a tool *does*, independent of who holds it.

satrap's flow analysis needs to know two things about every tool:

``ingest``   can it pull content the operator does not control into the
             agent's context?  ``"external"`` (the network / the shell) or
             ``"local"`` (the working tree) or ``None``.
``effect``   can it change the world in a way a human would want to approve?

The defaults below cover the standard coding-agent tool surface.  Anything the
taxonomy does not know — notably ``mcp__server__tool`` names, which are
server-defined and unbounded — is treated **conservatively**: unknown tools are
assumed to both ingest external content and produce effects, and are reported
as unclassified so the operator can pin them down.  Assuming a tool is inert
would let an unaudited MCP server silently erase every flow finding.

The whole table is data: ``--taxonomy path.json`` replaces or extends it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class ToolFacts:
    ingest: str | None          # "external" | "local" | None
    effect: bool
    risk: str                   # "critical" | "high" | "medium" | "low"
    delegation: bool = False
    classified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "ingest": self.ingest,
            "effect": self.effect,
            "risk": self.risk,
            "delegation": self.delegation,
            "classified": self.classified,
        }


_DEFAULT_TOOLS: dict[str, ToolFacts] = {
    # read-side
    "Read": ToolFacts(ingest="local", effect=False, risk="medium"),
    "Glob": ToolFacts(ingest="local", effect=False, risk="low"),
    "Grep": ToolFacts(ingest="local", effect=False, risk="low"),
    "NotebookRead": ToolFacts(ingest="local", effect=False, risk="medium"),
    # network-side
    "WebFetch": ToolFacts(ingest="external", effect=False, risk="high"),
    "WebSearch": ToolFacts(ingest="external", effect=False, risk="high"),
    # write-side
    "Write": ToolFacts(ingest=None, effect=True, risk="high"),
    "Edit": ToolFacts(ingest=None, effect=True, risk="high"),
    "NotebookEdit": ToolFacts(ingest=None, effect=True, risk="high"),
    # both
    "Bash": ToolFacts(ingest="external", effect=True, risk="critical"),
    "Execute": ToolFacts(ingest="external", effect=True, risk="critical"),
    # delegation
    "Task": ToolFacts(ingest=None, effect=False, risk="high", delegation=True),
    "Agent": ToolFacts(ingest=None, effect=False, risk="high", delegation=True),
    # inert
    "TodoWrite": ToolFacts(ingest=None, effect=False, risk="low"),
    "ExitPlanMode": ToolFacts(ingest=None, effect=False, risk="low"),
}

#: What we assume about a tool nobody classified.  Conservative by design.
UNKNOWN_FACTS = ToolFacts(
    ingest="external", effect=True, risk="high", delegation=False, classified=False
)


class TaxonomyError(ValueError):
    """Raised when a taxonomy override file is malformed."""


@dataclass
class Taxonomy:
    tools: dict[str, ToolFacts]
    spawn_tools: frozenset[str]

    @staticmethod
    def default() -> "Taxonomy":
        tools = dict(_DEFAULT_TOOLS)
        spawn = frozenset(n for n, f in tools.items() if f.delegation)
        return Taxonomy(tools=tools, spawn_tools=spawn)

    @staticmethod
    def load(path: str | Path) -> "Taxonomy":
        """Load a taxonomy override; unspecified tools keep their defaults."""
        p = Path(path)
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except OSError as exc:
            raise TaxonomyError(f"cannot read taxonomy {p}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise TaxonomyError(f"taxonomy {p} is not valid JSON: {exc}") from exc
        if not isinstance(raw, dict):
            raise TaxonomyError(f"taxonomy {p} must be a JSON object")

        tax = Taxonomy.default()
        entries = raw.get("tools", {})
        if not isinstance(entries, dict):
            raise TaxonomyError(f"taxonomy {p}: 'tools' must be an object")
        for name, spec in entries.items():
            if not isinstance(spec, dict):
                raise TaxonomyError(f"taxonomy {p}: entry {name!r} must be an object")
            ingest = spec.get("ingest")
            if ingest not in (None, "external", "local"):
                raise TaxonomyError(
                    f"taxonomy {p}: entry {name!r} has invalid ingest {ingest!r}"
                )
            risk = spec.get("risk", "medium")
            if risk not in ("critical", "high", "medium", "low"):
                raise TaxonomyError(f"taxonomy {p}: entry {name!r} has invalid risk {risk!r}")
            tax.tools[name] = ToolFacts(
                ingest=ingest,
                effect=bool(spec.get("effect", False)),
                risk=str(risk),
                delegation=bool(spec.get("delegation", False)),
                classified=True,
            )
        extra_spawn = raw.get("spawn_tools")
        spawn = {n for n, f in tax.tools.items() if f.delegation}
        if extra_spawn is not None:
            if not isinstance(extra_spawn, list):
                raise TaxonomyError(f"taxonomy {p}: 'spawn_tools' must be a list")
            spawn |= {str(s) for s in extra_spawn}
        tax.spawn_tools = frozenset(spawn)
        return tax

    # -- queries ----------------------------------------------------------

    def facts(self, tool: str) -> ToolFacts:
        if tool in self.tools:
            return self.tools[tool]
        # Prefix rules let a taxonomy classify a whole MCP server at once.
        best: tuple[int, ToolFacts] | None = None
        for name, f in self.tools.items():
            if name.endswith("*") and tool.startswith(name[:-1]):
                score = len(name)
                if best is None or score > best[0]:
                    best = (score, f)
        if best is not None:
            return best[1]
        return UNKNOWN_FACTS

    def is_spawn(self, tool: str) -> bool:
        return tool in self.spawn_tools or self.facts(tool).delegation

    def ingesters(self, caps: Iterable[str], domain: str | None = None) -> set[str]:
        out = set()
        for t in caps:
            ing = self.facts(t).ingest
            if ing is None:
                continue
            if domain is None or ing == domain:
                out.add(t)
        return out

    def effectors(self, caps: Iterable[str]) -> set[str]:
        return {t for t in caps if self.facts(t).effect}

    def unclassified(self, caps: Iterable[str]) -> set[str]:
        return {t for t in caps if not self.facts(t).classified}

    def high_risk(self, caps: Iterable[str]) -> set[str]:
        return {t for t in caps if self.facts(t).risk in ("critical", "high")}


__all__ = ["Taxonomy", "TaxonomyError", "ToolFacts", "UNKNOWN_FACTS"]
