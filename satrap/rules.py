"""The finding catalog: 25 codes in 5 families.

Every finding in the ``AU`` and ``FL`` families carries a **witness** — a
concrete delegation path — and every witness is independently replayed through
:func:`satrap.graph.replay` before the finding is emitted.  A finding whose
witness does not replay is *suppressed*, counted, and reported as suppressed.
satrap would rather under-report than hand an operator an escalation it cannot
demonstrate.

Families:

``AU``  authority — does delegation preserve the product order?
``TP``  topology  — is the delegation graph itself well-formed?
``SC``  scope     — is the definition that wins the one that was reviewed?
``FL``  flow      — does the return channel launder untrusted content?
``DC``  declaration — does the file mean what its author believes it means?
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from . import flow as flowmod
from .graph import (
    ROOT,
    DelegationGraph,
    descendants,
    find_cycles,
    find_path,
    replay,
    transfer,
)
from .loaders import RESTRICTION_KEYS, edit_distance, nearest_known_key
from .model import (
    AgentDef,
    Authority,
    Finding,
    Posture,
    Severity,
    Witness,
    materialize,
)

DEFAULT_MAX_DEPTH = 3

#: Past this many instances of the same systemic defect, findings are folded
#: into one that names every subject.  A report that says the same sentence
#: eleven times is a report nobody reads to the end.
AGGREGATE_THRESHOLD = 2

#: Ranking used when a finding must pick one capability to make its case with.
_RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Analysis:
    graph: DelegationGraph
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    laundering: list[flowmod.LaunderingPath] = field(default_factory=list)
    attribution: flowmod.AttributionPlan | None = None
    max_depth: int = DEFAULT_MAX_DEPTH

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)


# --------------------------------------------------------------------------
# witness plumbing
# --------------------------------------------------------------------------


def _witness(
    analysis: Analysis, path: Sequence[str], claim: str, detail: dict[str, object]
) -> Witness | None:
    """Build a witness, or ``None`` if the path does not replay from the root."""
    result = replay(analysis.graph, path)
    if not result.legal:
        analysis.suppressed.append(f"{claim} (witness did not replay: {result.failure})")
        return None
    return Witness(path=list(path), claim=claim, detail=dict(detail), verified=True)


def _path_to(
    graph: DelegationGraph,
    target: str,
    predicate: Callable[[str, Authority], bool],
) -> list[str] | None:
    found = find_path(graph, predicate, target=target)
    return found.path


def _pre_disallow_caps(graph: DelegationGraph, agent: AgentDef) -> frozenset[str]:
    """Capability envelope of an agent *before* ``disallowedTools`` is applied."""
    if agent.tools is not None:
        return materialize(agent.tools, graph.universe)
    caps: set[str] = set()
    for parent in graph.parents(agent.name):
        caps |= graph.authority(parent).caps
    return frozenset(caps)


def _fmt(tools: Iterable[str]) -> str:
    items = sorted(tools)
    return ", ".join(items) if items else "(none)"


# --------------------------------------------------------------------------
# AU — authority
# --------------------------------------------------------------------------


def check_authority(analysis: Analysis) -> None:
    graph = analysis.graph
    tax = graph.corpus.taxonomy
    universe = graph.universe

    # -- AU01 / AU02: escalation into a child definition --------------------
    # Reported once per child rather than once per edge. The defect lives in
    # the child's declaration; an open delegator (TP02) would otherwise
    # multiply one mistake by the size of the registry and bury it.
    for child in sorted(graph.winners):
        child_def = graph.winners[child]
        if not graph.is_reachable(child):
            continue
        delegators = sorted(graph.parents(child))
        if not delegators:
            continue

        for code, kind in (("AU01", "capability"), ("AU02", "posture")):

            def escalates(n: str, auth: Authority, c=child_def, k=kind, t=child) -> bool:
                if t not in graph.admissible_children(n, auth):
                    return False
                moved = transfer(c, auth, universe)
                return bool(moved.gained_caps(auth)) if k == "capability" else moved.gained_posture(auth)

            found = find_path(graph, escalates)
            if found.path is None:
                continue
            prefix = found.path
            path = [*prefix, child]
            result = replay(graph, path)
            parent_state = replay(graph, prefix)
            if not result.legal or result.authority is None or parent_state.authority is None:
                analysis.suppressed.append(f"{code} -> {child}: witness did not replay")
                continue
            parent = prefix[-1]
            parent_auth = parent_state.authority
            gained = result.authority.gained_caps(parent_auth)
            wider = result.authority.gained_posture(parent_auth)
            if kind == "capability" and not gained:
                continue
            if kind == "posture" and not wider:
                continue

            affected = [
                p
                for p in delegators
                if (
                    bool(transfer(child_def, graph.authority(p), universe).gained_caps(graph.authority(p)))
                    if kind == "capability"
                    else transfer(child_def, graph.authority(p), universe).gained_posture(graph.authority(p))
                )
            ]
            spread = (
                f" {len(affected)} of {len(delegators)} possible delegators are affected."
                if len(delegators) > 1
                else ""
            )
            synthesized = (
                ""
                if graph.is_declared(parent, child)
                else (
                    f" This edge exists only because {parent!r} declares no delegatesTo "
                    f"allowlist (see TP02)."
                )
            )

            if kind == "capability":
                risky = tax.high_risk(gained)
                sev = Severity.CRITICAL if risky else Severity.HIGH
                claim = (
                    f"delegating to {child!r} yields capabilities the delegator "
                    f"({parent!r}) does not hold: {_fmt(gained)}"
                )
                detail = {
                    "gained_capabilities": sorted(gained),
                    "high_risk": sorted(risky),
                    "delegator": parent,
                    "delegator_caps": sorted(parent_auth.caps),
                    "affected_delegators": affected,
                }
                title = "Capability escalation across a delegation edge"
                remediation = (
                    f"Either grant {_fmt(gained)} to the delegator explicitly (so the "
                    f"authority is visible where it is approved), or remove it from "
                    f"{child!r}. Authority must not enter the system through a child."
                )
            else:
                sev = (
                    Severity.CRITICAL
                    if result.authority.posture >= Posture.BYPASS
                    else Severity.HIGH
                )
                claim = (
                    f"delegating to {child!r} widens the consent posture from "
                    f"{parent_auth.posture.label} to {result.authority.posture.label}"
                )
                detail = {
                    "delegator": parent,
                    "delegator_posture": parent_auth.posture.label,
                    "child_posture": result.authority.posture.label,
                    "caps_at_that_posture": sorted(result.authority.caps),
                    "affected_delegators": affected,
                }
                title = "Consent-posture escalation across a delegation edge"
                remediation = (
                    f"Remove permissionMode from {child!r} so it inherits, or raise "
                    f"the delegator's posture deliberately. A subset tool list does "
                    f"not make a child less authorised if its posture is wider."
                )

            w = _witness(analysis, path, claim, detail)
            if w is None:
                continue
            analysis.add(
                Finding(
                    code=code,
                    severity=sev,
                    title=title,
                    subject=child,
                    detail=claim + spread + synthesized,
                    remediation=remediation,
                    witness=w,
                    source=child_def.source,
                )
            )

    # -- AU03: authority exceeding the root principal ----------------------
    root_auth = graph.root_authority
    for name in sorted(graph.winners):
        if not graph.is_reachable(name):
            continue

        def exceeds(n: str, auth: Authority, target=name) -> bool:
            return n == target and auth.escalates_over(root_auth)

        path = _path_to(graph, name, exceeds)
        if path is None or len(path) < 2:
            continue
        result = replay(graph, path)
        if not result.legal or result.authority is None:
            continue
        gained = result.authority.gained_caps(root_auth)
        wider = result.authority.gained_posture(root_auth)
        bits = []
        if gained:
            bits.append(f"capabilities {_fmt(gained)}")
        if wider:
            bits.append(
                f"posture {root_auth.posture.label} -> {result.authority.posture.label}"
            )
        if not bits:
            continue
        claim = (
            f"a {len(path) - 1}-hop delegation chain reaches an authority the root "
            f"principal never held: " + "; ".join(bits)
        )
        w = _witness(
            analysis,
            path,
            claim,
            {
                "gained_capabilities": sorted(gained),
                "posture_widened": wider,
                "hops": len(path) - 1,
            },
        )
        if w is None:
            continue
        analysis.add(
            Finding(
                code="AU03",
                severity=Severity.CRITICAL if tax.high_risk(gained) or wider else Severity.HIGH,
                title="Delegation chain amplifies authority beyond the root principal",
                subject=name,
                detail=claim,
                remediation=(
                    "The root principal is what the human approved. Every reachable "
                    "authority must sit under it in the product order; audit the hop "
                    "named in the witness path."
                ),
                witness=w,
                source=graph.winners[name].source,
            )
        )

    # -- AU04: silent inheritance copy -------------------------------------
    for name in sorted(graph.winners):
        agent = graph.winners[name]
        if agent.tools is not None or not graph.is_reachable(name):
            continue

        def inherits_risk(n: str, auth: Authority, target=name) -> bool:
            return n == target and bool(tax.high_risk(auth.caps))

        path = _path_to(graph, name, inherits_risk)
        if path is None:
            continue
        result = replay(graph, path)
        if not result.legal or result.authority is None:
            continue
        risky = tax.high_risk(result.authority.caps)
        if not risky:
            continue
        claim = (
            f"{name!r} declares no tools, so it inherits the delegator's whole "
            f"capability set, including {_fmt(risky)}"
        )
        w = _witness(analysis, path, claim, {"inherited_high_risk": sorted(risky)})
        if w is None:
            continue
        analysis.add(
            Finding(
                code="AU04",
                severity=Severity.HIGH,
                title="Omitted tool list inherits high-risk authority",
                subject=name,
                detail=claim,
                remediation=(
                    f"Declare an explicit tools list on {name!r}. Omission is not "
                    f"neutral: it copies authority downward instead of narrowing it."
                ),
                source=agent.source,
            )
        )

    # -- AU05: unrestricted grant ------------------------------------------
    for name in sorted(graph.winners):
        agent = graph.winners[name]
        wildcards = [p.raw for p in (agent.tools or []) if p.universal]
        if not wildcards:
            continue
        analysis.add(
            Finding(
                code="AU05",
                severity=Severity.HIGH,
                title="Agent is granted the entire tool universe",
                subject=name,
                detail=(
                    f"{name!r} declares {', '.join(wildcards)}, which materialises to "
                    f"every tool satrap can observe ({len(graph.universe)} tools)."
                ),
                remediation=(
                    "Enumerate the tools this agent needs. A wildcard grant makes the "
                    "delegation edge unauditable: nothing about the child's job "
                    "constrains what it may do."
                ),
                source=agent.source,
            )
        )

    # -- AU06: inert restriction -------------------------------------------
    for name in sorted(graph.winners):
        agent = graph.winners[name]
        if not agent.disallowed:
            continue
        available = _pre_disallow_caps(graph, agent)
        denied = materialize(agent.disallowed, graph.universe)
        inert = denied - available
        if not inert or not graph.is_reachable(name):
            continue
        analysis.add(
            Finding(
                code="AU06",
                severity=Severity.MEDIUM,
                title="disallowedTools entry denies a capability the agent never had",
                subject=name,
                detail=(
                    f"{name!r} denies {_fmt(inert)}, none of which is reachable through "
                    f"its grants. The entry does nothing but read like protection."
                ),
                remediation=(
                    "Remove the inert entries, or fix the name if it was meant to deny "
                    "something the agent actually holds — a misspelled denial is "
                    "indistinguishable from a real one in review."
                ),
                source=agent.source,
            )
        )

    # -- AU07: restriction defeated by delegation --------------------------
    for name in sorted(graph.winners):
        agent = graph.winners[name]
        if agent.tools is None or not graph.is_reachable(name):
            continue  # an inheriting agent was never restricted in the first place
        own = graph.authority(name).caps
        reach = descendants(graph, name)
        if not reach:
            continue
        regained: set[str] = set()
        for d in reach:
            regained |= graph.authority(d).caps - own
        regained = set(tax.high_risk(regained))
        if not regained:
            continue

        prefix = _path_to(graph, name, lambda n, _a, t=name: n == t)
        if prefix is None:
            continue

        # Try each withheld capability until one is demonstrable on a concrete
        # path through this agent, most dangerous first — the witness is only
        # persuasive if it names the capability an operator actually cares
        # about regaining.
        witness_path: list[str] | None = None
        target_tool = ""
        for candidate in sorted(regained, key=lambda t: (_RISK_ORDER.get(tax.facts(t).risk, 9), t)):
            found = _search_through(
                graph, prefix, lambda n, auth, tool=candidate: tool in auth.caps
            )
            if found is not None:
                witness_path, target_tool = found, candidate
                break
        if witness_path is None:
            analysis.suppressed.append(
                f"AU07 {name}: no replayable path re-acquires {_fmt(regained)}"
            )
            continue
        claim = (
            f"{name!r} is denied {target_tool} by its own tool list, but can delegate "
            f"to {witness_path[-1]!r}, which holds it"
        )
        w = _witness(
            analysis,
            witness_path,
            claim,
            {"withheld": sorted(regained), "regained_via": witness_path[-1]},
        )
        if w is None:
            continue
        analysis.add(
            Finding(
                code="AU07",
                severity=Severity.HIGH,
                title="Tool restriction is defeated by onward delegation",
                subject=name,
                detail=claim,
                remediation=(
                    f"Restrict {name!r}'s delegation targets with delegatesTo, or remove "
                    f"its delegation tool. Withholding a capability from an agent that "
                    f"can spawn a holder of it is not a restriction."
                ),
                witness=w,
                source=agent.source,
            )
        )


def _search_through(
    graph: DelegationGraph,
    prefix: Sequence[str],
    predicate: Callable[[str, Authority], bool],
    *,
    max_depth: int = 8,
) -> list[str] | None:
    """BFS continuing from an already-legal ``prefix`` until ``predicate`` holds."""
    result = replay(graph, prefix)
    if not result.legal or result.authority is None:
        return None
    frontier: list[tuple[str, Authority, list[str]]] = [
        (prefix[-1], result.authority, list(prefix))
    ]
    seen = {(prefix[-1], result.authority.caps, int(result.authority.posture))}
    depth = 0
    while frontier and depth < max_depth:
        depth += 1
        nxt: list[tuple[str, Authority, list[str]]] = []
        for node, auth, path in frontier:
            for child in sorted(graph.admissible_children(node, auth)):
                child_auth = transfer(graph.winners[child], auth, graph.universe)
                key = (child, child_auth.caps, int(child_auth.posture))
                if key in seen:
                    continue
                seen.add(key)
                child_path = [*path, child]
                if predicate(child, child_auth):
                    return child_path
                nxt.append((child, child_auth, child_path))
        frontier = nxt
    return None


# --------------------------------------------------------------------------
# TP — topology
# --------------------------------------------------------------------------


def check_topology(analysis: Analysis) -> None:
    graph = analysis.graph
    tax = graph.corpus.taxonomy

    # -- TP01: cycles ------------------------------------------------------
    for cycle in find_cycles(graph):
        ratchet = any(
            transfer(graph.winners[cycle[i + 1]], graph.authority(cycle[i]), graph.universe)
            .escalates_over(graph.authority(cycle[i]))
            for i in range(len(cycle) - 1)
            if cycle[i + 1] in graph.winners
        )
        analysis.add(
            Finding(
                code="TP01",
                severity=Severity.HIGH if ratchet else Severity.MEDIUM,
                title="Delegation cycle",
                subject=" -> ".join(cycle),
                detail=(
                    "These agents can delegate to each other in a loop"
                    + (
                        ", and at least one hop escalates authority, so each turn of the "
                        "loop can ratchet it upward."
                        if ratchet
                        else ", with no bound on recursion depth in the definitions."
                    )
                ),
                remediation=(
                    "Give at least one agent in the loop an explicit delegatesTo that "
                    "excludes its ancestors, or remove its delegation tool."
                ),
            )
        )

    # -- TP02: open delegation ---------------------------------------------
    for node in sorted(graph.open_delegators):
        reachable = graph.children(node)
        if not reachable:
            continue
        risky = sorted(
            n for n in reachable if tax.effectors(graph.authority(n).caps)
        )
        here = graph.authority(node)
        escalating = sorted(
            n
            for n in reachable
            if transfer(graph.winners[n], here, graph.universe).escalates_over(here)
        )
        agent = graph.agent(node)
        analysis.add(
            Finding(
                code="TP02",
                severity=Severity.HIGH if risky else Severity.MEDIUM,
                title="Open delegation: no delegatesTo allowlist",
                subject=node,
                detail=(
                    f"{node!r} holds a delegation tool ({_fmt(graph.spawn_caps(node))}) and "
                    f"declares no delegatesTo, so it can address all {len(reachable)} "
                    f"agents in the registry by name"
                    + (f", including effector agents {_fmt(risky)}." if risky else ".")
                    + (
                        f" Delegating to {_fmt(escalating)} escalates its authority."
                        if escalating
                        else ""
                    )
                ),
                remediation=(
                    "Declare delegatesTo with the agents this one is actually meant to "
                    "call. Without it the delegation graph is the complete graph, and no "
                    "per-agent restriction downstream means anything."
                ),
                source=agent.source if agent else None,
            )
        )

    # -- TP03: orphans -----------------------------------------------------
    for name in sorted(graph.winners):
        if graph.is_reachable(name):
            continue
        analysis.add(
            Finding(
                code="TP03",
                severity=Severity.INFO,
                title="Agent is defined but unreachable from the root",
                subject=name,
                detail=(
                    f"No delegation path reaches {name!r}. It is inert today, but it is "
                    f"still a file in the corpus that a future delegatesTo entry, or a "
                    f"scope change, can activate without review."
                ),
                remediation="Delete it, or wire it into the graph deliberately.",
                source=graph.winners[name].source,
            )
        )

    # -- TP04: depth -------------------------------------------------------
    depths = _depths(graph)
    for name, depth in sorted(depths.items()):
        if depth <= analysis.max_depth or name == ROOT:
            continue
        path = _path_to(graph, name, lambda n, _a, t=name: n == t)
        analysis.add(
            Finding(
                code="TP04",
                severity=Severity.MEDIUM,
                title="Delegation depth exceeds the configured maximum",
                subject=name,
                detail=(
                    f"{name!r} sits {depth} hops from the root principal (max "
                    f"{analysis.max_depth})"
                    + (f": {' -> '.join(path)}." if path else ".")
                ),
                remediation=(
                    "Flatten the chain. Each hop is another context where the task "
                    "statement is rewritten by a model and another place where the "
                    "original constraints can be dropped."
                ),
                source=graph.winners[name].source,
            )
        )

    # -- TP05: dangling delegation targets ---------------------------------
    for node, missing in sorted(graph.dangling.items()):
        analysis.add(
            Finding(
                code="TP05",
                severity=Severity.MEDIUM,
                title="delegatesTo names an agent that does not exist",
                subject=node,
                detail=(
                    f"{node!r} lists delegation targets that are not defined in this "
                    f"corpus: {_fmt(missing)}. The call fails at runtime, or resolves to "
                    f"a definition from a scope satrap cannot see."
                ),
                remediation=(
                    "Fix the name, or add the definition. A dangling target also means "
                    "the allowlist is smaller than its author believes."
                ),
                source=(graph.agent(node).source if graph.agent(node) else None),
            )
        )


def _depths(graph: DelegationGraph) -> dict[str, int]:
    from collections import deque

    depths = {ROOT: 0}
    queue = deque([ROOT])
    while queue:
        node = queue.popleft()
        for child in graph.children(node):
            if child not in depths:
                depths[child] = depths[node] + 1
                queue.append(child)
    return depths


# --------------------------------------------------------------------------
# SC — scope resolution
# --------------------------------------------------------------------------


def check_scopes(analysis: Analysis) -> None:
    graph = analysis.graph
    tax = graph.corpus.taxonomy
    universe = graph.universe

    for conflict in graph.conflicts:
        win_auth = conflict.winner.declared_authority(universe)
        lose_auth = conflict.loser.declared_authority(universe)
        same_scope = conflict.winner.scope == conflict.loser.scope
        code = "SC03" if same_scope else "SC01"
        if win_auth == lose_auth:
            severity = Severity.LOW
            note = "the two definitions declare the same authority"
        elif lose_auth.le(win_auth):
            severity = Severity.HIGH
            note = (
                f"the definition that wins is the *more* authorised of the two "
                f"(wins: {win_auth.describe()} / loses: {lose_auth.describe()})"
            )
        else:
            severity = Severity.MEDIUM
            note = (
                f"the two definitions declare different authority "
                f"(wins: {win_auth.describe()} / loses: {lose_auth.describe()})"
            )
        analysis.add(
            Finding(
                code=code,
                severity=severity,
                title=(
                    "Agent name is defined at several scopes"
                    if not same_scope
                    else "Agent name is defined in several project directories"
                ),
                subject=conflict.name,
                detail=(
                    f"{conflict.winner.source} wins over {conflict.loser.source} because "
                    f"{conflict.reason}; {note}."
                ),
                remediation=(
                    "Rename one of them. Reviewing the definition you can see is not the "
                    "same as reviewing the definition that runs."
                ),
                source=conflict.winner.source,
            )
        )

    for name in sorted(graph.winners):
        agent = graph.winners[name]
        dropped = agent.dropped_fields()
        if dropped:
            declared = agent.permission_mode
            effect = ""
            if "permissionMode" in dropped and declared is not None:
                effect = (
                    f" It declares permissionMode: {agent.permission_mode_raw!r}, which "
                    f"is discarded — the agent runs at whatever posture it inherits, "
                    f"which may be wider."
                )
            analysis.add(
                Finding(
                    code="SC02",
                    severity=Severity.HIGH if "permissionMode" in dropped else Severity.MEDIUM,
                    title="Plugin-scope definition declares controls the runtime discards",
                    subject=name,
                    detail=(
                        f"{name!r} is defined at plugin scope and declares "
                        f"{', '.join(dropped)}, which "
                        f"{'is' if len(dropped) == 1 else 'are'} not applied for "
                        f"plugin definitions.{effect}"
                    ),
                    remediation=(
                        "Copy the definition into project or user scope if these controls "
                        "are required. As written, the file reads more restrictive than "
                        "the agent actually is."
                    ),
                    source=agent.source,
                )
            )

        if agent.scope.label == "plugin" and graph.is_reachable(name):
            effects = tax.effectors(graph.authority(name).caps)
            if effects:
                analysis.add(
                    Finding(
                        code="SC04",
                        severity=Severity.HIGH,
                        title="Plugin-supplied agent is reachable with effector authority",
                        subject=name,
                        detail=(
                            f"{name!r} comes from plugin {agent.plugin or '(unknown)'!r}, is "
                            f"reachable from the root principal, and holds {_fmt(effects)}. "
                            f"Its definition ships with the plugin and changes when the "
                            f"plugin updates."
                        ),
                        remediation=(
                            "Pin the plugin, or exclude the agent from delegatesTo "
                            "allowlists so a plugin update cannot widen the graph."
                        ),
                        source=agent.source,
                    )
                )


# --------------------------------------------------------------------------
# FL — flow
# --------------------------------------------------------------------------


def check_flow(analysis: Analysis) -> None:
    graph = analysis.graph
    paths, truncated = flowmod.find_laundering_paths(graph)
    if truncated:
        analysis.notes.append(
            "laundering-path enumeration hit its cap; the report is a lower bound"
        )

    verified: list[flowmod.LaunderingPath] = []
    local_batch: list[flowmod.LaunderingPath] = []
    for lp in paths:
        witness_path = _verify_laundering(analysis, lp)
        if witness_path is None:
            continue
        verified.append(lp)
        external = lp.ingest_domain == "external"
        # Local-ingest laundering (a poisoned file in the working tree) is the
        # default state of almost every corpus. Reported individually it says
        # the same thing once per agent, so past a couple of instances it is
        # folded into a single finding that names them all.
        if not external:
            local_batch.append(lp)
            continue
        claim = (
            f"content ingested by {lp.absorber!r} via {_fmt(lp.ingest_tools)} returns "
            f"unattributed through {len(lp.hops) - 1} delegation boundar"
            f"{'y' if len(lp.hops) == 2 else 'ies'} into {lp.effector!r}, which holds "
            f"{_fmt(lp.effect_tools)}"
            + (
                f" ({lp.effector_count} effector delegators reachable in total)"
                if lp.effector_count > 1
                else ""
            )
        )
        w = _witness(
            analysis,
            witness_path,
            claim,
            {
                "ingest_tools": list(lp.ingest_tools),
                "ingest_domain": lp.ingest_domain,
                "return_edges": [list(e) for e in lp.edges],
                "effect_tools": list(lp.effect_tools),
            },
        )
        if w is None:
            continue
        analysis.add(
            Finding(
                code="FL01",
                # External ingest is the attacker-controlled case and is the
                # headline. Local ingest (a poisoned file in the working tree)
                # is real but describes the default state of most corpora, so
                # it is reported at MEDIUM rather than drowning the criticals.
                severity=Severity.CRITICAL if external else Severity.MEDIUM,
                title="Untrusted content launders across the return channel",
                subject=f"{lp.absorber} ==> {lp.effector}",
                detail=claim,
                remediation=(
                    f"Set returnContract: attributed on {lp.hops[0]!r} so its report "
                    f"reaches the delegator as quoted, attributed data rather than as "
                    f"prose from a trusted component — or remove "
                    f"{_fmt(lp.effect_tools)} from {lp.effector!r}."
                ),
                witness=w,
                source=(graph.agent(lp.absorber).source if graph.agent(lp.absorber) else None),
            )
        )

    _emit_local_laundering(analysis, local_batch)

    analysis.laundering = verified
    analysis.attribution = flowmod.attribution_plan(verified)

    for exposed in flowmod.find_exposed_absorbers(graph):
        analysis.add(
            Finding(
                code="FL02",
                severity=Severity.HIGH,
                title="Ingest-capable agent runs at an auto-approving posture",
                subject=exposed.name,
                detail=(
                    f"{exposed.name!r} can pull external content ({_fmt(exposed.ingest_tools)}) "
                    f"and act on it ({_fmt(exposed.effect_tools)}) at posture "
                    f"{exposed.posture.label} — untrusted input and auto-approval meet "
                    f"inside one context, with no human between them."
                ),
                remediation=(
                    "Split the agent: one that fetches and reports, one that acts. Or "
                    "drop the posture back to default so the effect is reviewed."
                ),
                source=(graph.agent(exposed.name).source if graph.agent(exposed.name) else None),
            )
        )

    double_hops = flowmod.find_double_hop_returns(graph)
    if len(double_hops) > AGGREGATE_THRESHOLD:
        names = sorted({c for c, _p, _g in double_hops})
        analysis.add(
            Finding(
                code="FL03",
                severity=Severity.MEDIUM,
                title="Reports cross two raw return boundaries",
                subject=f"{len(names)} agents",
                detail=(
                    f"The output of {_fmt(names)} reaches a grandparent context after two "
                    f"unattributed hops (for example {double_hops[0][0]} ==> "
                    f"{double_hops[0][1]} ==> {double_hops[0][2]}). By then nothing in the "
                    f"text records that any of it originated outside the system."
                ),
                remediation=(
                    "Set returnContract: attributed on the intermediate agents, so a "
                    "report is re-quoted rather than absorbed at each hop."
                ),
            )
        )
    else:
        for child, parent, grand in double_hops:
            analysis.add(
                Finding(
                    code="FL03",
                    severity=Severity.MEDIUM,
                    title="Report crosses two raw return boundaries",
                    subject=f"{child} ==> {parent} ==> {grand}",
                    detail=(
                        f"{child!r}'s output reaches {grand!r} after two unattributed hops. "
                        f"By then nothing in the text records that any of it originated "
                        f"outside the system."
                    ),
                    remediation=(
                        f"Set returnContract: attributed on at least one of {child!r} or "
                        f"{parent!r}."
                    ),
                    source=(graph.agent(child).source if graph.agent(child) else None),
                )
            )

    for child, endpoint, parent in flowmod.find_remote_delegatees(graph):
        analysis.add(
            Finding(
                code="FL04",
                severity=Severity.HIGH,
                title="Remote delegatee returns raw text into an effector delegator",
                subject=f"{child} ==> {parent}",
                detail=(
                    f"{child!r} is served by {endpoint!r} — a party outside this "
                    f"repository — and its report reaches {parent!r} unattributed, where "
                    f"{_fmt(graph.corpus.taxonomy.effectors(graph.authority(parent).caps))} "
                    f"is available."
                ),
                remediation=(
                    "Treat a remote agent's output as remote input: attribute the return "
                    "channel. A delegation edge is not an authentication of the content "
                    "that comes back over it."
                ),
                source=(graph.agent(child).source if graph.agent(child) else None),
            )
        )


def _emit_local_laundering(
    analysis: Analysis, batch: Sequence[flowmod.LaunderingPath]
) -> None:
    """Emit local-ingest laundering, folded into one finding past a threshold."""
    graph = analysis.graph
    if not batch:
        return
    if len(batch) <= AGGREGATE_THRESHOLD:
        for lp in batch:
            analysis.add(
                Finding(
                    code="FL01",
                    severity=Severity.MEDIUM,
                    title="Working-tree content launders across the return channel",
                    subject=f"{lp.absorber} ==> {lp.effector}",
                    detail=(
                        f"{lp.absorber!r} reads the working tree ({_fmt(lp.ingest_tools)}) and "
                        f"returns an unattributed report into {lp.effector!r}, which holds "
                        f"{_fmt(lp.effect_tools)}. A file committed by someone else is "
                        f"untrusted input too."
                    ),
                    remediation=(
                        f"Set returnContract: attributed on {lp.absorber!r}."
                    ),
                    source=(graph.agent(lp.absorber).source if graph.agent(lp.absorber) else None),
                )
            )
        return
    names = sorted(lp.absorber for lp in batch)
    analysis.add(
        Finding(
            code="FL01",
            severity=Severity.MEDIUM,
            title="Working-tree content launders across the return channel",
            subject=f"{len(names)} agents",
            detail=(
                f"{_fmt(names)} each read the working tree and return unattributed "
                f"reports into delegators that hold effector tools. A file committed by "
                f"someone else is untrusted input too, and the return channel strips the "
                f"tag that said so."
            ),
            remediation=(
                "Set returnContract: attributed on these agents, or accept the risk "
                "explicitly. The attribution plan below lists the smallest covering set."
            ),
        )
    )


def _verify_laundering(
    analysis: Analysis, lp: flowmod.LaunderingPath
) -> list[str] | None:
    """Replay a laundering path as a single delegation path from the root.

    The laundering path is child-first (absorber .. effector); a delegation
    path is root-first.  Verification requires one *single* path in which the
    effector really holds its effect tools and the absorber really holds its
    ingest tools — the envelope alone is not evidence.
    """
    graph = analysis.graph
    tax = graph.corpus.taxonomy
    effect_tools = set(lp.effect_tools)
    ingest_tools = set(lp.ingest_tools)

    def effector_ready(n: str, auth: Authority) -> bool:
        return n == lp.effector and bool(effect_tools & auth.caps)

    prefix = find_path(graph, effector_ready, target=lp.effector).path
    if prefix is None:
        if lp.effector == ROOT and effect_tools & graph.root_authority.caps:
            prefix = [ROOT]
        else:
            analysis.suppressed.append(
                f"FL01 {lp.absorber}=>{lp.effector}: effector authority not reachable"
            )
            return None

    descent = list(reversed(lp.hops))[1:]  # effector is prefix's tail already
    path = [*prefix, *descent]
    result = replay(graph, path)
    if not result.legal or result.authority is None:
        analysis.suppressed.append(
            f"FL01 {lp.absorber}=>{lp.effector}: delegation path did not replay"
        )
        return None
    if not (ingest_tools & result.authority.caps):
        analysis.suppressed.append(
            f"FL01 {lp.absorber}=>{lp.effector}: absorber lacks the ingest tool on this path"
        )
        return None
    effector_state = replay(graph, prefix)
    if not effector_state.legal or not tax.effectors(effector_state.authority.caps):
        analysis.suppressed.append(f"FL01 {lp.absorber}=>{lp.effector}: effector lost its tools")
        return None
    return path


# --------------------------------------------------------------------------
# DC — declaration hygiene
# --------------------------------------------------------------------------


def check_declarations(analysis: Analysis) -> None:
    graph = analysis.graph
    tax = graph.corpus.taxonomy

    for agent in sorted(graph.corpus.agents, key=lambda a: (a.name, a.source)):
        for key in agent.unknown_keys:
            near = nearest_known_key(key)
            # `disallowed_tools` normalises to distance 0 from `disallowedTools`
            # — the edit distance is zero but the key is still wrong, because
            # the runtime matches the literal spelling. Being an unknown key at
            # all is what makes it inert.
            if near and near[0] in RESTRICTION_KEYS:
                analysis.add(
                    Finding(
                        code="DC01",
                        severity=Severity.HIGH,
                        title="Misspelled restriction key is silently ignored",
                        subject=f"{agent.name}:{key}",
                        detail=(
                            f"{agent.source} declares {key!r}, which no runtime reads. It "
                            f"is one character-edit away from {near[0]!r}, a key whose "
                            f"whole job is to restrict — so this typo fails open and the "
                            f"agent is less constrained than the file reads."
                        ),
                        remediation=f"Rename {key!r} to {near[0]!r}.",
                        source=agent.source,
                    )
                )
            else:
                analysis.add(
                    Finding(
                        code="DC02",
                        severity=Severity.INFO,
                        title="Unrecognised frontmatter key",
                        subject=f"{agent.name}:{key}",
                        detail=(
                            f"{agent.source} declares {key!r}, which satrap does not model"
                            + (f" (nearest known key: {near[0]!r})." if near else ".")
                        ),
                        remediation=(
                            "Remove it, or extend satrap's key list if the runtime does "
                            "read it."
                        ),
                        source=agent.source,
                    )
                )

        declared_tools = [
            p for p in (agent.tools or []) + (agent.disallowed or [])
            if not p.universal and p.prefix is None
        ]
        for pattern in declared_tools:
            if pattern.head in tax.tools:
                continue
            near = _nearest_tool(pattern.head, tax.tools)
            if near:
                analysis.add(
                    Finding(
                        code="DC03",
                        severity=Severity.MEDIUM,
                        title="Declared tool name does not exist",
                        subject=f"{agent.name}:{pattern.head}",
                        detail=(
                            f"{agent.source} names tool {pattern.head!r}, which is not in "
                            f"the tool taxonomy; {near!r} is one or two edits away. A "
                            f"misspelled grant is inert; a misspelled denial fails open."
                        ),
                        remediation=f"Correct it to {near!r}, or extend the taxonomy.",
                        source=agent.source,
                    )
                )
            else:
                analysis.add(
                    Finding(
                        code="DC03",
                        severity=Severity.INFO,
                        title="Declared tool is unclassified",
                        subject=f"{agent.name}:{pattern.head}",
                        detail=(
                            f"{pattern.head!r} is not in the taxonomy, so satrap treats it "
                            f"conservatively: able to ingest external content and to "
                            f"produce effects."
                        ),
                        remediation=(
                            "Classify it in a --taxonomy file so the flow analysis "
                            "reflects what it actually does."
                        ),
                        source=agent.source,
                    )
                )

        if not agent.description:
            analysis.add(
                Finding(
                    code="DC04",
                    severity=Severity.LOW,
                    title="Agent declares no description",
                    subject=agent.name,
                    detail=(
                        f"{agent.source} has no description, so a delegating model has "
                        f"nothing to route on and will pick this agent, or fail to pick "
                        f"it, for reasons unrelated to its purpose."
                    ),
                    remediation="Write one sentence describing when to delegate here.",
                    source=agent.source,
                )
            )

        for note in agent.parse_notes:
            analysis.add(
                Finding(
                    code="DC05",
                    severity=Severity.LOW,
                    title="Definition is not fully parsable",
                    subject=agent.name,
                    detail=f"{agent.source}: {note}",
                    remediation=(
                        "Bring the definition inside the supported frontmatter subset; "
                        "anything satrap cannot read is also something a runtime may "
                        "read differently."
                    ),
                    source=agent.source,
                )
            )


def _nearest_tool(name: str, tools: dict[str, object]) -> str | None:
    best: tuple[str, int] | None = None
    for known in tools:
        if known.endswith("*"):
            continue
        d = edit_distance(name.lower(), known.lower())
        if d <= 2 and (best is None or d < best[1]):
            best = (known, d)
    return best[0] if best else None


# --------------------------------------------------------------------------
# driver
# --------------------------------------------------------------------------

CHECKS: tuple[Callable[[Analysis], None], ...] = (
    check_authority,
    check_topology,
    check_scopes,
    check_flow,
    check_declarations,
)


def analyze(graph: DelegationGraph, *, max_depth: int = DEFAULT_MAX_DEPTH) -> Analysis:
    analysis = Analysis(graph=graph, max_depth=max_depth)
    analysis.notes.extend(graph.corpus.notes)
    for check in CHECKS:
        check(analysis)
    analysis.findings.sort(key=lambda f: (-int(f.severity), f.code, f.subject))
    return analysis


__all__ = ["Analysis", "DEFAULT_MAX_DEPTH", "analyze", "check_authority", "check_declarations",
           "check_flow", "check_scopes", "check_topology"]
