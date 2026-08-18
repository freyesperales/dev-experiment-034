"""Corpus loading: both dialects, discovery, and failure behaviour."""

from __future__ import annotations

import json

import pytest

from satrap.loaders import (
    CorpusError,
    discover_agents,
    edit_distance,
    load_agent_file,
    load_corpus,
    nearest_known_key,
)
from satrap.model import Posture, Scope
from satrap.taxonomy import Taxonomy, TaxonomyError


def write(path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# -- dialects ---------------------------------------------------------------


def test_markdown_and_json_dialects_normalise_identically(tmp_path):
    md = write(
        tmp_path / "a.md",
        "---\nname: a\ndescription: d\ntools: [Read, Bash]\nreturnContract: attributed\n---\nbody\n",
    )
    js = write(
        tmp_path / "a.json",
        json.dumps(
            {
                "name": "a",
                "description": "d",
                "tools": ["Read", "Bash"],
                "returnContract": "attributed",
            }
        ),
    )
    from_md = load_agent_file(md, scope=Scope.PROJECT)
    from_js = load_agent_file(js, scope=Scope.PROJECT)
    assert from_md.name == from_js.name == "a"
    assert [p.head for p in from_md.tools] == [p.head for p in from_js.tools]
    assert from_md.return_contract == from_js.return_contract == "attributed"


def test_handoffs_is_accepted_as_an_alias_for_delegates_to(tmp_path):
    path = write(tmp_path / "a.json", json.dumps({"name": "a", "handoffs": ["b", "c"]}))
    assert load_agent_file(path, scope=Scope.PROJECT).delegates_to == ["b", "c"]


def test_comma_separated_tools_string_is_split(tmp_path):
    path = write(tmp_path / "a.md", "---\nname: a\ntools: Read, Bash\n---\n")
    assert [p.head for p in load_agent_file(path, scope=Scope.PROJECT).tools] == ["Read", "Bash"]


def test_missing_tools_key_means_inherit_not_empty(tmp_path):
    path = write(tmp_path / "a.md", "---\nname: a\n---\n")
    assert load_agent_file(path, scope=Scope.PROJECT).tools is None


def test_empty_tools_list_means_no_tools(tmp_path):
    path = write(tmp_path / "a.md", "---\nname: a\ntools: []\n---\n")
    assert load_agent_file(path, scope=Scope.PROJECT).tools == []


# -- failure behaviour ------------------------------------------------------


def test_a_broken_definition_becomes_a_note_not_an_exception(tmp_path):
    path = write(tmp_path / "a.md", "no frontmatter at all\n")
    agent = load_agent_file(path, scope=Scope.PROJECT)
    assert agent.name == "a"
    assert any("fence" in n for n in agent.parse_notes)


def test_invalid_json_definition_becomes_a_note(tmp_path):
    path = write(tmp_path / "a.json", "{not json")
    agent = load_agent_file(path, scope=Scope.PROJECT)
    assert any("not valid JSON" in n for n in agent.parse_notes)


def test_unknown_permission_mode_is_noted_and_left_inheriting(tmp_path):
    path = write(tmp_path / "a.md", "---\nname: a\npermissionMode: whatever\n---\n")
    agent = load_agent_file(path, scope=Scope.PROJECT)
    assert agent.permission_mode is None
    assert any("permission mode" in n for n in agent.parse_notes)


def test_name_mismatch_with_filename_is_noted(tmp_path):
    path = write(tmp_path / "a.md", "---\nname: elsewhere\n---\n")
    assert any("differs from file stem" in n for n in load_agent_file(path, scope=Scope.PROJECT).parse_notes)


def test_unknown_return_contract_falls_back_to_raw(tmp_path):
    path = write(tmp_path / "a.md", "---\nname: a\nreturnContract: probably-fine\n---\n")
    agent = load_agent_file(path, scope=Scope.PROJECT)
    assert agent.return_contract == "raw"
    assert any("returnContract" in n for n in agent.parse_notes)


def test_missing_corpus_raises(tmp_path):
    with pytest.raises(CorpusError):
        load_corpus(tmp_path / "nope")


def test_malformed_corpus_config_raises(tmp_path):
    write(tmp_path / "corpus.json", "{ nope")
    with pytest.raises(CorpusError):
        load_corpus(tmp_path)


def test_scope_path_that_does_not_exist_raises(tmp_path):
    write(tmp_path / "corpus.json", json.dumps({"scopes": [{"scope": "project", "path": "gone"}]}))
    with pytest.raises(CorpusError):
        load_corpus(tmp_path)


def test_unknown_scope_raises(tmp_path):
    write(tmp_path / "agents" / "a.md", "---\nname: a\n---\n")
    write(tmp_path / "corpus.json", json.dumps({"scopes": [{"scope": "wizard", "path": "agents"}]}))
    with pytest.raises(CorpusError):
        load_corpus(tmp_path)


# -- discovery --------------------------------------------------------------


def test_discovery_infers_scope_from_the_path(tmp_path):
    write(tmp_path / ".claude" / "agents" / "a.md", "---\nname: a\n---\n")
    write(tmp_path / "plugins" / "acme" / "agents" / "b.md", "---\nname: b\n---\n")
    write(tmp_path / "user" / "agents" / "c.md", "---\nname: c\n---\n")
    found = {a.name: a for a in discover_agents(tmp_path)}
    assert found["a"].scope is Scope.PROJECT
    assert found["b"].scope is Scope.PLUGIN and found["b"].plugin == "acme"
    assert found["c"].scope is Scope.USER


def test_discovery_ignores_files_outside_an_agents_directory(tmp_path):
    write(tmp_path / "README.md", "# not an agent\n")
    write(tmp_path / "agents" / "a.md", "---\nname: a\n---\n")
    assert [a.name for a in discover_agents(tmp_path)] == ["a"]


def test_corpus_without_config_still_loads_with_a_default_root(tmp_path):
    write(tmp_path / "agents" / "a.md", "---\nname: a\ndescription: d\ntools: [Read]\n---\n")
    corpus = load_corpus(tmp_path)
    assert corpus.root.permission_mode is Posture.DEFAULT
    assert any("no root principal" in n for n in corpus.notes)


def test_universe_includes_declared_tools_outside_the_taxonomy(tmp_path):
    write(tmp_path / "agents" / "a.md", "---\nname: a\ntools: [Read, Kubectl]\n---\n")
    assert "Kubectl" in load_corpus(tmp_path).universe


# -- taxonomy ---------------------------------------------------------------


def test_unknown_tools_are_treated_conservatively():
    facts = Taxonomy.default().facts("mcp__vendor__anything")
    assert facts.ingest == "external" and facts.effect is True
    assert facts.classified is False


def test_taxonomy_prefix_rule_classifies_a_whole_server(tmp_path):
    path = write(
        tmp_path / "tax.json",
        json.dumps({"tools": {"mcp__db__*": {"ingest": "local", "effect": False, "risk": "low"}}}),
    )
    tax = Taxonomy.load(path)
    assert tax.facts("mcp__db__query").ingest == "local"
    assert tax.facts("mcp__other__x").classified is False


def test_taxonomy_rejects_invalid_entries(tmp_path):
    path = write(tmp_path / "tax.json", json.dumps({"tools": {"X": {"ingest": "sideways"}}}))
    with pytest.raises(TaxonomyError):
        Taxonomy.load(path)


def test_extra_spawn_tools_are_honoured(tmp_path):
    path = write(tmp_path / "tax.json", json.dumps({"spawn_tools": ["Delegate"]}))
    assert Taxonomy.load(path).is_spawn("Delegate")


# -- near-miss detection ----------------------------------------------------


def test_typo_of_a_restriction_key_is_detected():
    assert nearest_known_key("disallowed_tools")[0] == "disallowedTools"
    assert nearest_known_key("permission_mode")[0] == "permissionMode"


def test_unrelated_key_has_no_near_match():
    assert nearest_known_key("owner") is None


def test_edit_distance_basics():
    assert edit_distance("Read", "Read") == 0
    assert edit_distance("Bsah", "Bash") == 2
    assert edit_distance("", "abc") == 3
