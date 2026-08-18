"""Scope resolution, the delegation graph, and the authority fixpoint.

The analysis here is a *combined* reachability and authority computation, and
it has to be combined: which agents a node can delegate to depends on whether
it holds a delegation tool, and whether it holds a delegation tool depends on
what it inherited along the delegation path.  Neither can be computed first.

So both are grown together to a least fixpoint:

    eff[root]  = the human-approved root authority
    eff[child] = join over parents p of  transfer(child, eff[p])
    edges      = { (p, c) : eff[p] holds a delegation tool
                            and p's allowlist admits c }

``transfer`` and ``join`` are monotone, and the lattice
(2^universe x 4 postures) is finite, so the iteration terminates at the least
fixpoint by Kleene's theorem.  Edges only ever get added (authority only ever
grows), so the combined iteration is monotone too.

The important property of ``transfer`` is that it is **not** decreasing.  A
child that omits ``tools`` inherits its parent's whole capability set, so
delegation copies authority rather than narrowing it — which is precisely the
gap between "delegation chains narrow scope monotonically" as a design
principle and what a corpus of definitions actually implements.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from .loaders import Corpus
from .model import AgentDef, Authority, Posture, RootDef, Scope, materialize

ROOT = RootDef.NAME

#: Safety valve for the witness search.  Corpora are small; this only exists so
#: a pathological input degrades into an honest "search truncated" note instead
#: of hanging.
MAX_WITNESS_STATES = 50_000


# --------------------------------------------------------------------------
# scope resolution
# --------------------------------------------------------------------------


@dataclass
class ScopeConflict:
    name: str
    winner: AgentDef
    loser: AgentDef
    reason: str


def _precedence(agent: AgentDef) -> tuple[int, int, str]:
    """Sort key: scope rank, then project-dir depth (nearest wins), then path."""
    depth = 0 if agent.project_dir in ("", ".") else len(agent.project_dir.split("/"))
    return (int(agent.scope), depth, agent.source)


def resolve_scopes(agents: Sequence[AgentDef]) -> tuple[dict[str, AgentDef], list[ScopeConflict]]:
    """Pick the definition that actually wins for each name.

    Precedence is managed > cli > project (deepest directory first) > user >
    plugin, matching the documented resolution order.
    """
    by_name: dict[str, list[AgentDef]] = {}
    for a in agents:
        by_name.setdefault(a.key, []).append(a)

    winners: dict[str, AgentDef] = {}
    conflicts: list[ScopeConflict] = []
    for name, group in by_name.items():
        ordered = sorted(group, key=_precedence, reverse=True)
        winner = ordered[0]
        winners[name] = winner
        for loser in ordered[1:]:
            if loser.scope != winner.scope:
                reason = f"scope {winner.scope.label} outranks {loser.scope.label}"
            elif loser.project_dir != winner.project_dir:
                reason = (
                    f"project directory {winner.project_dir!r} is nearer than "
                    f"{loser.project_dir!r}"
                )
            else:
                reason = "same scope and directory; file order decides"
            conflicts.append(ScopeConflict(name=name, winner=winner, loser=loser, reason=reason))
    return winners, conflicts


# --------------------------------------------------------------------------
# the transfer function
# --------------------------------------------------------------------------


def transfer(agent: AgentDef, inherited: Authority, universe: Iterable[str]) -> Authority:
    """Authority a child actually holds when reached from ``inherited``.

    * ``tools`` omitted            -> inherit the parent's capability set verbatim
    * ``tools`` present            -> exactly what is declared
    * ``disallowedTools``          -> subtracted last, so denial wins
    * ``permissionMode`` omitted   -> inherit the parent's posture
    * plugin scope                 -> ``permissionMode`` is dropped by the runtime,
                                      so the declared value does not apply
    """
    universe = frozenset(universe)
    caps = inherited.caps if agent.tools is None else materialize(agent.tools, universe)
    if agent.disallowed:
        caps = caps - materialize(agent.disallowed, universe)
    mode = agent.effective_permission_mode()
    posture = inherited.posture if mode is None else mode
    return Authority(frozenset(caps), Posture(posture))


# --------------------------------------------------------------------------
# the graph
# --------------------------------------------------------------------------


@dataclass
class DelegationGraph:
    corpus: Corpus
    winners: dict[str, AgentDef]
    conflicts: list[ScopeConflict]
    universe: frozenset[str]
    root_authority: Authority
    effective: dict[str, Authority] = field(default_factory=dict)
    edges: dict[str, set[str]] = field(default_factory=dict)
    dangling: dict[str, list[str]] = field(default_factory=dict)
    open_delegators: set[str] = field(default_factory=set)
    #: Edges whose delegator named the target in an explicit allowlist.  Edges
    #: outside this set exist only because a delegator has no allowlist at all,
    #: so the delegation tool can address every agent by name.  The distinction
    #: matters for reporting: a synthesised edge is not a decision anybody made,
    #: it is a consequence of the missing allowlist, and attributing a separate
    #: escalation finding to each of them buries the one defect that caused
    #: them all.
    declared_edges: set[tuple[str, str]] = field(default_factory=set)

    # -- accessors --------------------------------------------------------

    def agent(self, name: str) -> AgentDef | None:
        return self.winners.get(name)

    def authority(self, name: str) -> Authority:
        return self.effective.get(name, Authority(frozenset(), Posture.PLAN))

    def is_reachable(self, name: str) -> bool:
        return name in self.effective

    def children(self, name: str) -> set[str]:
        return self.edges.get(name, set())

    def is_declared(self, parent: str, child: str) -> bool:
        return (parent, child) in self.declared_edges

    def parents(self, name: str) -> set[str]:
        return {p for p, cs in self.edges.items() if name in cs}

    def nodes(self) -> list[str]:
        return [ROOT] + sorted(self.winners)

    def spawn_caps(self, name: str) -> set[str]:
        tax = self.corpus.taxonomy
        return {t for t in self.authority(name).caps if tax.is_spawn(t)}

    def can_delegate(self, name: str) -> bool:
        return bool(self.spawn_caps(name))

    # -- allowlist --------------------------------------------------------

    def _allowlist(self, name: str) -> list[str] | None:
        if name == ROOT:
            return self.corpus.root.delegates_to
        agent = self.winners.get(name)
        return agent.delegates_to if agent else []

    def admissible_children(self, name: str, caps: Authority) -> set[str]:
        """Which agents ``name`` may spawn, given it currently holds ``caps``."""
        tax = self.corpus.taxonomy
        if not any(tax.is_spawn(t) for t in caps.caps):
            return set()
        allow = self._allowlist(name)
        if allow is None:
            # No allowlist: the delegation tool can address every agent in the
            # registry by name.  This is the "open delegation" hazard.
            return set(self.winners)
        return {n for n in allow if n in self.winners}


def build_graph(corpus: Corpus) -> DelegationGraph:
    """Resolve scopes and run the combined edge/authority fixpoint."""
    winners, conflicts = resolve_scopes(corpus.agents)
    # Wildcards expand over the grantable set, never over misspellings.
    universe = corpus.grantable
    root_auth = corpus.root.authority(universe)

    graph = DelegationGraph(
        corpus=corpus,
        winners=winners,
        conflicts=conflicts,
        universe=universe,
        root_authority=root_auth,
    )
    graph.effective[ROOT] = root_auth
    graph.edges[ROOT] = set()

    work: deque[str] = deque([ROOT])
    while work:
        node = work.popleft()
        auth = graph.effective[node]
        kids = graph.admissible_children(node, auth)
        allow = graph._allowlist(node)
        if kids and allow is None:
            graph.open_delegators.add(node)
        graph.edges.setdefault(node, set())
        for child in sorted(kids):
            graph.edges[node].add(child)
            if allow is not None:
                graph.declared_edges.add((node, child))
            propagated = transfer(winners[child], auth, universe)
            current = graph.effective.get(child)
            merged = propagated if current is None else current.join(propagated)
            if current is None or merged != current:
                graph.effective[child] = merged
                work.append(child)

    # Record delegation targets that name an agent nobody defines.
    for name in [ROOT, *winners]:
        allow = graph._allowlist(name)
        if allow:
            missing = [t for t in allow if t not in winners]
            if missing:
                graph.dangling[name] = missing

    for name in winners:
        graph.edges.setdefault(name, set())
    return graph


# --------------------------------------------------------------------------
# witness search & verification
# --------------------------------------------------------------------------


@dataclass
class PathReplay:
    """Result of independently replaying a delegation path from the root."""

    legal: bool
    authority: Authority | None
    failure: str | None = None


def replay(graph: DelegationGraph, path: Sequence[str]) -> PathReplay:
    """Re-derive the authority at the end of ``path``, checking every hop.

    This is intentionally independent of the fixpoint: it walks the declared
    definitions again and re-checks that each hop is a legal delegation.  A
    finding whose witness path does not replay is dropped.
    """
    if not path or path[0] != ROOT:
        return PathReplay(False, None, "path does not start at the root principal")
    auth = graph.root_authority
    for i in range(1, len(path)):
        parent, child = path[i - 1], path[i]
        if child not in graph.winners:
            return PathReplay(False, None, f"{child!r} is not a defined agent")
        admissible = graph.admissible_children(parent, auth)
        if child not in admissible:
            return PathReplay(
                False, None, f"{parent!r} cannot delegate to {child!r} at this point"
            )
        auth = transfer(graph.winners[child], auth, graph.universe)
    return PathReplay(True, auth, None)


@dataclass
class WitnessSearch:
    path: list[str] | None
    authority: Authority | None
    truncated: bool = False


def find_path(
    graph: DelegationGraph,
    predicate: Callable[[str, Authority], bool],
    *,
    target: str | None = None,
    max_states: int = MAX_WITNESS_STATES,
) -> WitnessSearch:
    """Shortest delegation path from the root satisfying ``predicate``.

    BFS over ``(node, authority)`` states rather than over nodes: the same
    agent reached by two different parents can hold two different authorities,
    and collapsing them would lose exactly the escalation we are hunting for.
    The state space is finite because the authority lattice is.
    """
    start = (ROOT, graph.root_authority)
    if predicate(ROOT, graph.root_authority) and target in (None, ROOT):
        return WitnessSearch([ROOT], graph.root_authority)

    seen: set[tuple[str, frozenset[str], int]] = {(ROOT, start[1].caps, int(start[1].posture))}
    queue: deque[tuple[str, Authority, list[str]]] = deque([(ROOT, graph.root_authority, [ROOT])])
    explored = 0

    while queue:
        node, auth, path = queue.popleft()
        explored += 1
        if explored > max_states:
            return WitnessSearch(None, None, truncated=True)
        for child in sorted(graph.admissible_children(node, auth)):
            child_auth = transfer(graph.winners[child], auth, graph.universe)
            key = (child, child_auth.caps, int(child_auth.posture))
            if key in seen:
                continue
            seen.add(key)
            child_path = [*path, child]
            if (target is None or child == target) and predicate(child, child_auth):
                return WitnessSearch(child_path, child_auth)
            queue.append((child, child_auth, child_path))
    return WitnessSearch(None, None)


def find_cycles(
    graph: DelegationGraph, limit: int = 32, *, declared_only: bool = True
) -> list[list[str]]:
    """Elementary cycles in the delegation graph, capped at ``limit``.

    Uses iterative DFS with an explicit stack; only cycles among defined agents
    are reported (the root has no incoming edges by construction).

    ``declared_only`` restricts the walk to edges somebody actually wrote down.
    An open delegator makes the graph complete, so it trivially creates cycles
    through every agent — reporting those as distinct findings would say the
    same thing N times when TP02 already says it once.
    """
    cycles: list[list[str]] = []
    seen_signatures: set[tuple[str, ...]] = set()

    def step(node: str) -> list[str]:
        kids = sorted(graph.children(node))
        if declared_only:
            kids = [c for c in kids if graph.is_declared(node, c)]
        return kids

    for start in sorted(graph.winners):
        if not graph.is_reachable(start):
            continue
        stack: list[tuple[str, list[str]]] = [(start, [start])]
        while stack and len(cycles) < limit:
            node, path = stack.pop()
            for child in step(node):
                if child == start:
                    sig = _canonical_cycle(path)
                    if sig not in seen_signatures:
                        seen_signatures.add(sig)
                        cycles.append([*path, start])
                elif child not in path and len(path) < 12 and child > start:
                    stack.append((child, [*path, child]))
        if len(cycles) >= limit:
            break
    return cycles


def _canonical_cycle(path: Sequence[str]) -> tuple[str, ...]:
    """Rotation-invariant signature so A->B->A and B->A->B collapse."""
    if not path:
        return ()
    lo = min(range(len(path)), key=lambda i: path[i])
    return tuple(path[lo:]) + tuple(path[:lo])


def descendants(graph: DelegationGraph, start: str) -> set[str]:
    out: set[str] = set()
    queue = deque(graph.children(start))
    while queue:
        node = queue.popleft()
        if node in out:
            continue
        out.add(node)
        queue.extend(graph.children(node))
    return out


def ancestors(graph: DelegationGraph, start: str) -> set[str]:
    out: set[str] = set()
    queue = deque(graph.parents(start))
    while queue:
        node = queue.popleft()
        if node in out:
            continue
        out.add(node)
        queue.extend(graph.parents(node))
    return out


__all__ = [
    "DelegationGraph",
    "PathReplay",
    "ROOT",
    "ScopeConflict",
    "WitnessSearch",
    "ancestors",
    "build_graph",
    "descendants",
    "find_cycles",
    "find_path",
    "replay",
    "resolve_scopes",
    "transfer",
]
