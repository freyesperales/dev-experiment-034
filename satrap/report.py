"""Scoring and rendering: text, JSON, and a Mermaid view of the graph."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .graph import ROOT, DelegationGraph
from .model import Finding, Severity
from .rules import Analysis

#: Deduction per finding.  INFO is worth zero: it is context for a human, not a
#: defect, and a tool that quietly bleeds score for informational output
#: teaches people to stop reading it.
WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 12.0,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.0,
    Severity.INFO: 0.0,
}

#: After this many findings of the same code, further ones count at a quarter
#: weight.  One systemic mistake repeated across twelve agents is one mistake,
#: and letting it drive the score to zero hides everything else.
FULL_WEIGHT_REPEATS = 3
REPEAT_FACTOR = 0.25

GRADES = ((90.0, "A"), (75.0, "B"), (60.0, "C"), (40.0, "D"))


@dataclass
class Score:
    value: int
    grade: str
    deduction: float
    counts: dict[str, int]


def score(findings: Iterable[Finding]) -> Score:
    seen: dict[str, int] = {}
    total = 0.0
    counts = {s.label: 0 for s in Severity}
    for f in sorted(findings, key=lambda f: (-int(f.severity), f.code)):
        counts[f.severity.label] += 1
        seen[f.code] = seen.get(f.code, 0) + 1
        weight = WEIGHTS[f.severity]
        if seen[f.code] > FULL_WEIGHT_REPEATS:
            weight *= REPEAT_FACTOR
        total += weight
    value = max(0, int(round(100.0 - total)))
    grade = "F"
    for threshold, letter in GRADES:
        if value >= threshold:
            grade = letter
            break
    return Score(value=value, grade=grade, deduction=round(total, 2), counts=counts)


# --------------------------------------------------------------------------
# text
# --------------------------------------------------------------------------

_BAR = "=" * 78
_RULE = "-" * 78


def render_text(analysis: Analysis, *, verbose: bool = False) -> str:
    graph = analysis.graph
    sc = score(analysis.findings)
    out: list[str] = []

    out.append(_BAR)
    out.append("satrap - delegation-plane audit")
    out.append(_BAR)
    out.append(f"corpus            : {graph.corpus.base}")
    out.append(f"agents defined    : {len(graph.corpus.agents)}")
    out.append(f"agents resolved   : {len(graph.winners)}")
    reachable = sum(1 for n in graph.winners if graph.is_reachable(n))
    out.append(f"reachable from root: {reachable}")
    out.append(f"delegation edges  : {sum(len(v) for v in graph.edges.values())}")
    out.append(f"tool universe     : {len(graph.universe)} tools")
    out.append(f"root authority    : {graph.root_authority.describe()}")
    out.append("")
    out.append(f"SCORE  {sc.value}/100   GRADE {sc.grade}")
    counts = "  ".join(
        f"{s.label}:{sc.counts[s.label]}" for s in sorted(Severity, reverse=True)
    )
    out.append(f"       {counts}")
    out.append("")

    if not analysis.findings:
        out.append("No findings. Every delegation edge preserves the product order, no")
        out.append("return channel launders untrusted content, and every definition that")
        out.append("wins resolution is the one that was written.")
    else:
        current: Severity | None = None
        for f in analysis.findings:
            if f.severity != current:
                current = f.severity
                out.append(_RULE)
                out.append(f"{f.severity.label}")
                out.append(_RULE)
            out.append(f"[{f.code}] {f.title}")
            out.append(f"    subject     : {f.subject}")
            if f.source:
                out.append(f"    source      : {f.source}")
            out.append(f"    detail      : {_wrap(f.detail, 18)}")
            if f.witness:
                out.append(f"    witness     : {f.witness.render_path()}")
                out.append(
                    f"    verified    : {'yes (replayed from root)' if f.witness.verified else 'no'}"
                )
            out.append(f"    remediation : {_wrap(f.remediation, 18)}")
            out.append("")

    if analysis.laundering and analysis.attribution:
        plan = analysis.attribution
        out.append(_RULE)
        out.append("RETURN-CHANNEL ATTRIBUTION PLAN")
        out.append(_RULE)
        out.append(
            f"{len(analysis.laundering)} laundering path(s); attributing "
            f"{len(plan.edges)} return edge(s) breaks "
            f"{'all of them' if plan.complete else f'{plan.covered} of them'}:"
        )
        for child, parent in plan.edges:
            out.append(f"    returnContract: attributed  on  {child}   (report reaches {parent})")
        out.append(
            "    (greedy hitting set - a small covering set, not a proven minimum)"
        )
        out.append("")

    if verbose or analysis.suppressed:
        out.append(_RULE)
        out.append(f"SUPPRESSED ({len(analysis.suppressed)})")
        out.append(_RULE)
        if analysis.suppressed:
            for s in analysis.suppressed[:40]:
                out.append(f"    - {s}")
            if len(analysis.suppressed) > 40:
                out.append(f"    ... and {len(analysis.suppressed) - 40} more")
        else:
            out.append("    (none)")
        out.append("")

    if analysis.notes:
        out.append(_RULE)
        out.append("NOTES")
        out.append(_RULE)
        for n in analysis.notes:
            out.append(f"    - {n}")
        out.append("")

    return "\n".join(out).rstrip() + "\n"


def _wrap(text: str, indent: int, width: int = 78) -> str:
    words = text.split()
    lines: list[str] = []
    cur = ""
    limit = width - indent
    for w in words:
        if not cur:
            cur = w
        elif len(cur) + 1 + len(w) <= limit:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    pad = " " * indent
    return ("\n" + pad).join(lines)


# --------------------------------------------------------------------------
# json
# --------------------------------------------------------------------------


def to_dict(analysis: Analysis) -> dict[str, object]:
    graph = analysis.graph
    sc = score(analysis.findings)
    return {
        "tool": "satrap",
        "version": 1,
        "corpus": str(graph.corpus.base),
        "summary": {
            "score": sc.value,
            "grade": sc.grade,
            "deduction": sc.deduction,
            "counts": sc.counts,
            "agents_defined": len(graph.corpus.agents),
            "agents_resolved": len(graph.winners),
            "agents_reachable": sum(1 for n in graph.winners if graph.is_reachable(n)),
            "edges": sum(len(v) for v in graph.edges.values()),
            "universe": sorted(graph.universe),
        },
        "root": {
            "capabilities": sorted(graph.root_authority.caps),
            "posture": graph.root_authority.posture.label,
        },
        "agents": [
            {
                "name": name,
                "scope": graph.winners[name].scope.label,
                "source": graph.winners[name].source,
                "reachable": graph.is_reachable(name),
                "effective_capabilities": sorted(graph.authority(name).caps),
                "effective_posture": graph.authority(name).posture.label,
                "return_contract": graph.winners[name].return_contract,
                "delegates_to": sorted(graph.children(name)),
            }
            for name in sorted(graph.winners)
        ],
        "findings": [f.to_dict() for f in analysis.findings],
        "laundering_paths": [
            {
                "absorber": lp.absorber,
                "ingest_tools": list(lp.ingest_tools),
                "ingest_domain": lp.ingest_domain,
                "hops": list(lp.hops),
                "effector": lp.effector,
                "effect_tools": list(lp.effect_tools),
            }
            for lp in analysis.laundering
        ],
        "attribution_plan": (
            {
                "edges": [list(e) for e in analysis.attribution.edges],
                "covered": analysis.attribution.covered,
                "total": analysis.attribution.total,
                "complete": analysis.attribution.complete,
            }
            if analysis.attribution
            else None
        ),
        "suppressed": list(analysis.suppressed),
        "notes": list(analysis.notes),
    }


# --------------------------------------------------------------------------
# mermaid
# --------------------------------------------------------------------------


def render_mermaid(analysis: Analysis) -> str:
    """A Mermaid flowchart of the delegation graph, annotated with authority."""
    graph = analysis.graph
    lines = ["flowchart TD"]
    ids: dict[str, str] = {}

    def nid(name: str) -> str:
        if name not in ids:
            ids[name] = "n" + str(len(ids))
        return ids[name]

    root_auth = graph.root_authority
    lines.append(
        f'    {nid(ROOT)}["root<br/>{root_auth.posture.label}<br/>'
        f'{len(root_auth.caps)} tools"]'
    )
    for name in sorted(graph.winners):
        auth = graph.authority(name)
        label = (
            f'{name}<br/>{auth.posture.label}<br/>{len(auth.caps)} tools'
            if graph.is_reachable(name)
            else f"{name}<br/>unreachable"
        )
        shape = f'["{label}"]' if graph.is_reachable(name) else f'(["{label}"])'
        lines.append(f"    {nid(name)}{shape}")

    escalating = {
        (f.subject.split(" -> ")[0], f.subject.split(" -> ")[-1])
        for f in analysis.findings
        if f.code in ("AU01", "AU02") and " -> " in f.subject
    }
    for parent in graph.nodes():
        for child in sorted(graph.children(parent)):
            arrow = "==>" if (parent, child) in escalating else "-->"
            lines.append(f"    {nid(parent)} {arrow} {nid(child)}")

    for lp in analysis.laundering:
        lines.append(
            f"    {nid(lp.absorber)} -.->|launders| {nid(lp.effector)}"
        )
    return "\n".join(lines) + "\n"


__all__ = ["Score", "WEIGHTS", "render_mermaid", "render_text", "score", "to_dict"]
