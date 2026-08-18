"""The return channel: laundering paths and the attribution plan."""

from __future__ import annotations

from satrap.flow import (
    LaunderingPath,
    attribution_plan,
    find_double_hop_returns,
    find_exposed_absorbers,
    find_laundering_paths,
    find_remote_delegatees,
)
from satrap.graph import build_graph
from satrap.loaders import load_corpus


def path(absorber: str, *hops: str, domain: str = "external") -> LaunderingPath:
    return LaunderingPath(
        absorber=absorber,
        ingest_tools=("WebFetch",),
        ingest_domain=domain,
        hops=(absorber, *hops),
        effector=hops[-1],
        effect_tools=("Write",),
    )


# -- laundering -------------------------------------------------------------


def test_attributed_return_contract_stops_laundering(fixtures_dir):
    """The sound corpus differs from the vulnerable one mostly in this field."""
    graph = build_graph(load_corpus(fixtures_dir / "sound"))
    paths, truncated = find_laundering_paths(graph)
    assert paths == []
    assert not truncated


def test_laundering_is_reported_once_per_absorber(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    paths, _ = find_laundering_paths(graph)
    absorbers = [p.absorber for p in paths]
    assert len(absorbers) == len(set(absorbers))


def test_laundering_path_records_the_nearest_effector(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    paths, _ = find_laundering_paths(graph)
    web = next(p for p in paths if p.absorber == "web-researcher")
    assert web.ingest_domain == "external"
    assert "WebFetch" in web.ingest_tools
    assert web.hops[0] == "web-researcher"
    assert web.effect_tools  # the effector really holds effectors
    assert web.effector_count >= 1


def test_edges_of_a_path_are_child_to_parent_pairs():
    p = path("a", "b", "c")
    assert p.edges == (("a", "b"), ("b", "c"))


# -- attribution plan -------------------------------------------------------


def test_attribution_plan_covers_every_path():
    paths = [path("a", "b", "c"), path("d", "b", "c"), path("e", "f")]
    plan = attribution_plan(paths)
    assert plan.complete
    assert plan.total == 3
    for p in paths:
        assert any(edge in p.edges for edge in plan.edges)


def test_attribution_plan_prefers_the_shared_edge():
    """One edge on three paths should be chosen before three separate edges."""
    paths = [path(name, "hub", "root") for name in ("a", "b", "c")]
    plan = attribution_plan(paths)
    assert ("hub", "root") in plan.edges
    assert len(plan.edges) == 1


def test_attribution_plan_is_deterministic():
    paths = [path("a", "x", "z"), path("b", "y", "z")]
    assert attribution_plan(paths).edges == attribution_plan(paths).edges


def test_empty_input_yields_an_empty_complete_plan():
    plan = attribution_plan([])
    assert plan.edges == [] and plan.complete


# -- the other flow checks --------------------------------------------------


def test_exposed_absorber_needs_both_ingest_and_effect(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    exposed = {e.name for e in find_exposed_absorbers(graph)}
    assert "deployer" in exposed          # Bash at bypassPermissions
    assert "web-researcher" not in exposed  # acceptEdits, but holds no effector


def test_remote_delegatee_is_reported_once(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    remotes = find_remote_delegatees(graph)
    assert [r[0] for r in remotes] == ["external-analyst"]
    assert remotes[0][1].startswith("https://analyst.vendor.example")


def test_double_hop_returns_are_one_per_originating_agent(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "vulnerable"))
    hops = find_double_hop_returns(graph)
    assert len(hops) == len({h[0] for h in hops})


def test_sound_corpus_has_no_double_hop_or_remote_exposure(fixtures_dir):
    graph = build_graph(load_corpus(fixtures_dir / "sound"))
    assert find_double_hop_returns(graph) == []
    assert find_remote_delegatees(graph) == []
    assert find_exposed_absorbers(graph) == []
