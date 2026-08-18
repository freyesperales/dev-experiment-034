"""Scope resolution, the delegation fixpoint, witness search, and replay."""

from __future__ import annotations

from satrap.graph import (
    ROOT,
    build_graph,
    descendants,
    find_cycles,
    find_path,
    replay,
    resolve_scopes,
)
from satrap.loaders import load_corpus
from satrap.model import AgentDef, Authority, Posture, Scope, ToolPattern


def agent(name, scope=Scope.PROJECT, source=None, project_dir=".", tools=None):
    return AgentDef(
        name=name,
        scope=scope,
        source=source or f"{scope.label}/{name}.md",
        project_dir=project_dir,
        tools=[ToolPattern.parse(t) for t in tools] if tools else None,
    )


# -- scope resolution -------------------------------------------------------


def test_scope_precedence_is_managed_over_project_over_user_over_plugin():
    defs = [
        agent("x", Scope.PLUGIN),
        agent("x", Scope.USER),
        agent("x", Scope.PROJECT),
        agent("x", Scope.MANAGED),
    ]
    winners, conflicts = resolve_scopes(defs)
    assert winners["x"].scope is Scope.MANAGED
    assert len(conflicts) == 3
    assert all(c.winner.scope is Scope.MANAGED for c in conflicts)


def test_nearest_project_directory_wins_within_project_scope():
    defs = [
        agent("x", Scope.PROJECT, project_dir="."),
        agent("x", Scope.PROJECT, project_dir="packages/api"),
    ]
    winners, conflicts = resolve_scopes(defs)
    assert winners["x"].project_dir == "packages/api"
    assert conflicts and "nearer" in conflicts[0].reason


def test_no_conflict_reported_for_distinct_names():
    winners, conflicts = resolve_scopes([agent("a"), agent("b")])
    assert set(winners) == {"a", "b"}
    assert conflicts == []


# -- the fixpoint -----------------------------------------------------------


def test_fixpoint_propagates_authority_down_the_chain(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "deepchain"))
    for tier in ("tier1", "tier2", "tier3", "tier4"):
        assert graph.is_reachable(tier)
    assert not graph.is_reachable("orphan")
    assert graph.authority("tier4").caps == {"Read", "Grep"}


def test_open_delegation_materialises_edges_to_every_agent(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    assert "orchestrator" in graph.open_delegators
    # An open delegator addresses the whole registry, minus nothing.
    assert graph.children("orchestrator") == set(graph.winners)


def test_declared_and_synthesised_edges_are_distinguished(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    assert graph.is_declared("reviewer", "deployer")      # from delegatesTo
    assert not graph.is_declared("orchestrator", "deployer")  # from open delegation


def test_inheriting_child_of_an_open_delegator_becomes_open_itself(fixtures_dir):
    """helper declares no tools, so it inherits Task and, with no allowlist, the graph."""
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    assert "Task" in graph.authority("helper").caps
    assert "helper" in graph.open_delegators


def test_fixpoint_terminates_on_a_cycle(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    assert "beta" in graph.children("alpha")
    assert "alpha" in graph.children("beta")


def test_dangling_delegation_targets_are_recorded(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    assert graph.dangling["alpha"] == ["ghost-writer"]


# -- cycles -----------------------------------------------------------------


def test_find_cycles_reports_declared_loops(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    cycles = find_cycles(graph)
    assert any(set(c) == {"alpha", "beta"} for c in cycles)


def test_find_cycles_ignores_synthesised_loops_by_default(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    declared = find_cycles(graph, declared_only=True)
    everything = find_cycles(graph, declared_only=False)
    assert len(everything) > len(declared)


# -- witnesses --------------------------------------------------------------


def test_replay_rejects_a_path_that_does_not_start_at_the_root(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "deepchain"))
    assert not replay(graph, ["tier1", "tier2"]).legal


def test_replay_rejects_an_illegal_hop(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "deepchain"))
    # tier1 delegates only to tier2, so root -> tier1 -> tier3 is not a path.
    result = replay(graph, [ROOT, "tier1", "tier3"])
    assert not result.legal
    assert "cannot delegate" in (result.failure or "")


def test_replay_accepts_and_re_derives_the_real_path(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "deepchain"))
    result = replay(graph, [ROOT, "tier1", "tier2", "tier3", "tier4"])
    assert result.legal
    assert result.authority is not None
    assert result.authority.caps == {"Read", "Grep"}


def test_find_path_returns_a_replayable_path(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    found = find_path(graph, lambda n, a: "Bash" in a.caps)
    assert found.path is not None
    assert replay(graph, found.path).legal


def test_find_path_returns_none_when_nothing_matches(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "deepchain"))
    assert find_path(graph, lambda n, a: "Bash" in a.caps).path is None


def test_descendants_of_a_leaf_are_empty(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "deepchain"))
    assert descendants(graph, "tier4") == set()
    assert descendants(graph, "tier1") == {"tier2", "tier3", "tier4"}
