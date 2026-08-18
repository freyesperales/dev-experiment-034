"""The two-axis authority lattice and the transfer function.

These are the tests that matter most: every finding satrap emits is downstream
of the claim that authority is a partial order over (capabilities x posture)
and that delegation does not necessarily descend in it.
"""

from __future__ import annotations

import pytest

from satrap.graph import transfer
from satrap.model import (
    AgentDef,
    Authority,
    Posture,
    PostureError,
    Scope,
    ToolPattern,
    materialize,
    parse_posture,
)

UNIVERSE = frozenset({"Read", "Write", "Bash", "Task", "WebFetch", "mcp__db__query"})


def agent(**kw) -> AgentDef:
    kw.setdefault("name", "a")
    kw.setdefault("scope", Scope.PROJECT)
    kw.setdefault("source", "a.md")
    return AgentDef(**kw)


def pats(*names: str) -> list[ToolPattern]:
    return [ToolPattern.parse(n) for n in names]


# -- the order --------------------------------------------------------------


def test_product_order_requires_both_axes():
    small = Authority(frozenset({"Read"}), Posture.DEFAULT)
    more_tools = Authority(frozenset({"Read", "Bash"}), Posture.DEFAULT)
    wider_posture = Authority(frozenset({"Read"}), Posture.BYPASS)

    assert small.le(more_tools)
    assert small.le(wider_posture)
    assert not more_tools.le(small)
    assert not wider_posture.le(small)


def test_subset_tools_with_wider_posture_is_still_an_escalation():
    """The finding capability-only review cannot make."""
    parent = Authority(frozenset({"Read", "Write", "Bash"}), Posture.DEFAULT)
    child = Authority(frozenset({"Read"}), Posture.BYPASS)

    assert child.caps < parent.caps          # strictly fewer tools
    assert child.escalates_over(parent)      # and yet more authorised
    assert child.gained_posture(parent)
    assert not child.gained_caps(parent)


def test_incomparable_authorities_are_escalations():
    a = Authority(frozenset({"Read"}), Posture.ACCEPT_EDITS)
    b = Authority(frozenset({"Bash"}), Posture.DEFAULT)
    assert not a.le(b) and not b.le(a)
    assert a.escalates_over(b) and b.escalates_over(a)


def test_join_is_least_upper_bound():
    a = Authority(frozenset({"Read"}), Posture.DEFAULT)
    b = Authority(frozenset({"Bash"}), Posture.BYPASS)
    j = a.join(b)
    assert j.caps == {"Read", "Bash"}
    assert j.posture is Posture.BYPASS
    assert a.le(j) and b.le(j)


def test_posture_ordering_is_the_security_ordering():
    assert Posture.PLAN < Posture.DEFAULT < Posture.ACCEPT_EDITS < Posture.BYPASS


def test_unknown_posture_raises_rather_than_defaulting():
    with pytest.raises(PostureError):
        parse_posture("mostly-fine")
    assert parse_posture("bypassPermissions") is Posture.BYPASS
    assert parse_posture("accept_edits") is Posture.ACCEPT_EDITS


# -- patterns ---------------------------------------------------------------


def test_prefix_wildcard_materialises_over_the_universe():
    caps = materialize(pats("mcp__db__*"), UNIVERSE)
    assert caps == {"mcp__db__query"}


def test_universal_pattern_takes_everything():
    assert materialize(pats("*"), UNIVERSE) == UNIVERSE


def test_argument_scope_is_normalised_to_the_tool_head():
    p = ToolPattern.parse("Bash(git:*)")
    assert p.head == "Bash" and p.arg_scope == "git:*"
    assert p.matches("Bash")


def test_exact_pattern_outside_the_universe_still_materialises():
    """So that 'grants a tool nobody defines' stays visible to DC03."""
    assert materialize(pats("Kubectl"), UNIVERSE) == {"Kubectl"}


# -- the transfer function --------------------------------------------------


def test_omitted_tools_inherits_the_whole_parent_set():
    parent = Authority(frozenset({"Read", "Bash", "Write"}), Posture.DEFAULT)
    child = transfer(agent(tools=None), parent, UNIVERSE)
    assert child.caps == parent.caps


def test_declared_tools_replace_rather_than_intersect():
    """A child can declare a tool its delegator lacks; that is AU01."""
    parent = Authority(frozenset({"Read"}), Posture.DEFAULT)
    child = transfer(agent(tools=pats("Bash")), parent, UNIVERSE)
    assert child.caps == {"Bash"}
    assert child.escalates_over(parent)


def test_disallowed_is_subtracted_last():
    parent = Authority(frozenset({"Read", "Bash"}), Posture.DEFAULT)
    child = transfer(agent(tools=None, disallowed=pats("Bash")), parent, UNIVERSE)
    assert child.caps == {"Read"}


def test_posture_inherits_when_omitted():
    parent = Authority(frozenset({"Read"}), Posture.ACCEPT_EDITS)
    assert transfer(agent(), parent, UNIVERSE).posture is Posture.ACCEPT_EDITS


def test_plugin_scope_drops_permission_mode():
    """Real documented behaviour, and the mechanism behind SC02."""
    parent = Authority(frozenset({"Read"}), Posture.BYPASS)
    plugin_agent = agent(
        scope=Scope.PLUGIN,
        permission_mode=Posture.PLAN,
        raw_keys={"permissionMode": "plan"},
    )
    resolved = transfer(plugin_agent, parent, UNIVERSE)
    assert resolved.posture is Posture.BYPASS, "declared 'plan' must not take effect"
    assert plugin_agent.dropped_fields() == ["permissionMode"]

    project_agent = agent(permission_mode=Posture.PLAN, raw_keys={"permissionMode": "plan"})
    assert transfer(project_agent, parent, UNIVERSE).posture is Posture.PLAN
    assert project_agent.dropped_fields() == []


def test_transfer_is_monotone_in_the_inherited_authority():
    """Monotonicity is what makes the fixpoint terminate at a least fixpoint."""
    low = Authority(frozenset({"Read"}), Posture.PLAN)
    high = Authority(frozenset({"Read", "Bash"}), Posture.BYPASS)
    inheriting = agent(tools=None)
    assert transfer(inheriting, low, UNIVERSE).le(transfer(inheriting, high, UNIVERSE))
