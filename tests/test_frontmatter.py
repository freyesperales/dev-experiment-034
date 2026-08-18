"""The frontmatter subset parser: what it accepts, and what it refuses to guess."""

from __future__ import annotations

import pytest

from satrap import frontmatter as fm


def parse(text: str) -> fm.Frontmatter:
    return fm.parse(text)


def test_scalars_and_types():
    doc = parse(
        "---\n"
        "name: reviewer\n"
        "quoted: 'hello world'\n"
        "dquoted: \"a: b\"\n"
        "number: 42\n"
        "negative: -7\n"
        "yes: true\n"
        "no: false\n"
        "nothing: null\n"
        "---\nbody\n"
    )
    assert doc.data["name"] == "reviewer"
    assert doc.data["quoted"] == "hello world"
    assert doc.data["dquoted"] == "a: b"
    assert doc.data["number"] == 42
    assert doc.data["negative"] == -7
    assert doc.data["yes"] is True
    assert doc.data["no"] is False
    assert doc.data["nothing"] is None
    assert doc.body.strip() == "body"


def test_flow_and_block_sequences_agree():
    flow = parse("---\ntools: [Read, Write, Bash]\n---\n")
    block = parse("---\ntools:\n  - Read\n  - Write\n  - Bash\n---\n")
    assert flow.data["tools"] == ["Read", "Write", "Bash"] == block.data["tools"]


def test_comments_are_stripped_outside_quotes():
    doc = parse("---\n# leading comment\nname: x  # trailing\nurl: 'http://a#b'\n---\n")
    assert doc.data["name"] == "x"
    assert doc.data["url"] == "http://a#b"


def test_wildcard_star_is_a_value_not_an_alias():
    doc = parse('---\ntools: "*"\n---\n')
    assert doc.data["tools"] == "*"
    assert not doc.notes


def test_crlf_is_normalised():
    doc = parse("---\r\nname: x\r\n---\r\nbody\r\n")
    assert doc.data["name"] == "x"


def test_nested_mapping_is_reported_not_guessed():
    doc = parse("---\nname: x\nhooks:\n  preToolUse: ./a.sh\n---\n")
    assert any("nested" in n or "indented" in n for n in doc.notes)
    assert "preToolUse" not in doc.data


def test_flow_mapping_is_reported():
    doc = parse("---\nhooks: {preToolUse: x}\n---\n")
    assert any("flow mapping" in n for n in doc.notes)


def test_multiline_scalar_is_reported():
    doc = parse("---\ndescription: |\n  line one\n---\n")
    assert any("multi-line" in n for n in doc.notes)


def test_duplicate_key_is_reported_and_last_wins():
    doc = parse("---\nname: a\nname: b\n---\n")
    assert doc.data["name"] == "b"
    assert any("duplicate" in n for n in doc.notes)


def test_missing_fence_raises():
    with pytest.raises(fm.FrontmatterError):
        parse("no frontmatter here\n")


def test_unterminated_fence_raises():
    with pytest.raises(fm.FrontmatterError):
        parse("---\nname: x\nstill going\n")


def test_empty_value_becomes_none():
    doc = parse("---\ndescription:\n---\n")
    assert doc.data["description"] is None
