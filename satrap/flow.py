"""The return channel: how untrusted content launders across an agent boundary.

Delegation is bidirectional.  The outbound half (who may spawn whom, holding
what authority) is :mod:`satrap.graph`.  This module is the inbound half, and
it is the one that gets forgotten: a subagent's final report is *free text
written into the parent's context*.

That matters because of what the boundary does to provenance.  Inside one
agent, a tool result arrives tagged — the harness knows this block came from
``WebFetch`` and is untrusted data, not instruction.  Cross the delegation
boundary and that tag is gone: the parent receives prose attributed to *its own
subagent*, a component it trusts by construction.  Content that entered the
system as an attacker-controlled web page leaves the child wearing the child's
authority.  If the parent then holds an effector tool, the untrusted text has
acquired the ability to direct effects it could never have directed directly.

A *laundering path* is therefore:

    ingest(child)  ->  raw return edge(s)  ->  effector ancestor

and the fix is not to sever the delegation — it is to mark the return channel,
so the parent receives the report as attributed, quoted data rather than as
prose from a trusted peer.  ``returnContract: attributed`` models that, and
:func:`attribution_plan` computes a small set of edges to mark.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Sequence

from .graph import ROOT, DelegationGraph
from .model import Posture

#: Bound on enumerated laundering paths, so a dense corpus degrades into an
#: honest "truncated" flag rather than an exponential walk.
MAX_PATHS = 2_000


@dataclass
class LaunderingPath:
    """One concrete provenance-loss path, child-first."""

    absorber: str
    ingest_tools: tuple[str, ...]
    ingest_domain: str          # "external" | "local"
    hops: tuple[str, ...]       # absorber, parent, ... , effector ancestor
    effector: str
    effect_tools: tuple[str, ...]
    effector_count: int = 1     # how many effector ancestors this absorber has

    @property
    def edges(self) -> tuple[tuple[str, str], ...]:
        """The return edges traversed, as (child, parent) pairs."""
        return tuple((self.hops[i], self.hops[i + 1]) for i in range(len(self.hops) - 1))

    def render(self) -> str:
        return " ==> ".join(self.hops)


def _returns_raw(graph: DelegationGraph, child: str) -> bool:
    """Does ``child``'s report reach its parent unattributed?"""
    agent = graph.agent(child)
    if agent is None:  # the root has no parent, so no return channel
        return False
    return agent.return_contract != "attributed"


def find_laundering_paths(
    graph: DelegationGraph, *, max_paths: int = MAX_PATHS
) -> tuple[list[LaunderingPath], bool]:
    """Enumerate one shortest laundering path per ingest-capable agent.

    Walks *upward* from every ingest-capable agent through raw return edges
    until it meets an ancestor that holds an effector tool.  Exactly one path
    per absorber is kept — the nearest effector ancestor, which is the one the
    operator has to fix — with a count of how many other effector ancestors
    exist.  Reporting every (absorber, effector) pair would restate one missing
    ``returnContract`` once per ancestor.
    """
    tax = graph.corpus.taxonomy
    paths: list[LaunderingPath] = []
    truncated = False

    for absorber in sorted(graph.winners):
        if not graph.is_reachable(absorber):
            continue
        auth = graph.authority(absorber)
        ingest_tools = tax.ingesters(auth.caps)
        if not ingest_tools:
            continue
        if not _returns_raw(graph, absorber):
            continue  # this child's report is attributed; nothing launders out of it
        domain = "external" if tax.ingesters(auth.caps, "external") else "local"
        domain_tools = tuple(sorted(tax.ingesters(auth.caps, domain)))

        queue: deque[tuple[str, tuple[str, ...]]] = deque([(absorber, (absorber,))])
        visited: set[str] = {absorber}
        nearest: LaunderingPath | None = None
        effector_count = 0
        while queue:
            if len(paths) >= max_paths:
                truncated = True
                break
            node, hops = queue.popleft()
            for parent in sorted(graph.parents(node)):
                if parent in visited or len(hops) > 12:
                    continue
                visited.add(parent)
                next_hops = (*hops, parent)
                effect_tools = tuple(sorted(tax.effectors(graph.authority(parent).caps)))
                if effect_tools:
                    effector_count += 1
                    if nearest is None:
                        nearest = LaunderingPath(
                            absorber=absorber,
                            ingest_tools=domain_tools,
                            ingest_domain=domain,
                            hops=next_hops,
                            effector=parent,
                            effect_tools=effect_tools,
                        )
                    # Stop climbing this branch: the nearest effector ancestor
                    # is the one the operator must fix.
                    continue
                if parent != ROOT and not _returns_raw(graph, parent):
                    continue  # this parent re-attributes on the way up
                queue.append((parent, next_hops))
        if nearest is not None:
            nearest.effector_count = effector_count
            paths.append(nearest)
        if truncated:
            break
    return paths, truncated


@dataclass
class AttributionPlan:
    """A small set of return edges which, if attributed, break every path."""

    edges: list[tuple[str, str]] = field(default_factory=list)
    covered: int = 0
    total: int = 0

    @property
    def complete(self) -> bool:
        return self.covered == self.total


def attribution_plan(paths: Sequence[LaunderingPath]) -> AttributionPlan:
    """Greedy hitting set over return edges.

    Minimum hitting set is NP-hard, so this is the standard greedy
    approximation with its ``H(n)`` bound — it is a remediation *suggestion*,
    not a claimed optimum, and the report says so.  Ties break on the edge name
    so the output is deterministic.
    """
    remaining = {i: set(p.edges) for i, p in enumerate(paths)}
    plan = AttributionPlan(total=len(paths))
    while remaining:
        counts: dict[tuple[str, str], int] = {}
        for edges in remaining.values():
            for e in edges:
                counts[e] = counts.get(e, 0) + 1
        if not counts:
            break
        best = max(sorted(counts), key=lambda e: counts[e])
        plan.edges.append(best)
        hit = [i for i, edges in remaining.items() if best in edges]
        for i in hit:
            del remaining[i]
        plan.covered += len(hit)
    return plan


@dataclass
class ExposedAbsorber:
    """An agent that both ingests untrusted content and can act on it alone."""

    name: str
    ingest_tools: tuple[str, ...]
    effect_tools: tuple[str, ...]
    posture: Posture


def find_exposed_absorbers(graph: DelegationGraph) -> list[ExposedAbsorber]:
    """Ingest-capable agents running at an auto-approving posture."""
    tax = graph.corpus.taxonomy
    out: list[ExposedAbsorber] = []
    for name in sorted(graph.winners):
        if not graph.is_reachable(name):
            continue
        auth = graph.authority(name)
        if auth.posture < Posture.ACCEPT_EDITS:
            continue
        ingest = tax.ingesters(auth.caps, "external")
        effects = tax.effectors(auth.caps)
        if ingest and effects:
            out.append(
                ExposedAbsorber(
                    name=name,
                    ingest_tools=tuple(sorted(ingest)),
                    effect_tools=tuple(sorted(effects)),
                    posture=auth.posture,
                )
            )
    return out


def find_remote_delegatees(graph: DelegationGraph) -> list[tuple[str, str, str]]:
    """(child, endpoint, effector parent) for raw-returning remote agents."""
    tax = graph.corpus.taxonomy
    out: list[tuple[str, str, str]] = []
    for name in sorted(graph.winners):
        agent = graph.agent(name)
        if agent is None or not agent.is_remote or not graph.is_reachable(name):
            continue
        if not _returns_raw(graph, name):
            continue
        for parent in sorted(graph.parents(name)):
            if tax.effectors(graph.authority(parent).caps):
                out.append((name, agent.endpoint or "", parent))
                break  # one finding per remote agent, not one per delegator
    return out


def find_double_hop_returns(graph: DelegationGraph) -> list[tuple[str, str, str]]:
    """Reports that cross two raw return edges, losing provenance twice.

    One representative triple per originating agent: the defect is that this
    agent's report travels two unattributed hops, and it is the same defect
    however many grandparents happen to exist.
    """
    out: list[tuple[str, str, str]] = []
    for child in sorted(graph.winners):
        if not graph.is_reachable(child) or not _returns_raw(graph, child):
            continue
        found: tuple[str, str, str] | None = None
        for parent in sorted(graph.parents(child)):
            if parent == ROOT or not _returns_raw(graph, parent):
                continue
            for grand in sorted(graph.parents(parent)):
                found = (child, parent, grand)
                break
            if found:
                break
        if found:
            out.append(found)
    return out


__all__ = [
    "AttributionPlan",
    "ExposedAbsorber",
    "LaunderingPath",
    "attribution_plan",
    "find_double_hop_returns",
    "find_exposed_absorbers",
    "find_laundering_paths",
    "find_remote_delegatees",
]
