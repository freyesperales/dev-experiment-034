"""End-to-end CLI behaviour, including the exit-code contract CI depends on."""

from __future__ import annotations

import json

import pytest

from satrap.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main


def run(capsys, *argv) -> tuple[int, str, str]:
    """Run the CLI and return (exit code, stdout, stderr).

    satrap reports errors through ``logging`` to stderr.  pytest installs its
    own root handler, so under test the records land in the logging capture
    rather than on the stream — hence the fallback below, which keeps these
    assertions about *what was reported* rather than about plumbing.
    """
    import logging

    records: list[str] = []

    class _Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    handler = _Collect()
    logger = logging.getLogger("satrap")
    logger.addHandler(handler)
    try:
        code = main(list(argv))
    finally:
        logger.removeHandler(handler)
    captured = capsys.readouterr()
    return code, captured.out, captured.err + "\n".join(records)


# -- exit codes -------------------------------------------------------------


def test_clean_corpus_exits_zero(capsys, fixtures_dir):
    code, out, _ = run(capsys, "audit", str(fixtures_dir / "sound"))
    assert code == EXIT_OK
    assert "GRADE A" in out


def test_findings_at_threshold_exit_one(capsys, fixtures_dir):
    code, _, _ = run(capsys, "audit", str(fixtures_dir / "vulnerable"))
    assert code == EXIT_FINDINGS


def test_fail_on_none_never_fails(capsys, fixtures_dir):
    code, _, _ = run(capsys, "audit", str(fixtures_dir / "vulnerable"), "--fail-on", "none")
    assert code == EXIT_OK


def test_fail_on_threshold_is_respected(capsys, fixtures_dir):
    """deepchain has only INFO/MEDIUM findings, so HIGH passes and MEDIUM fails."""
    target = str(fixtures_dir / "deepchain")
    assert run(capsys, "audit", target, "--fail-on", "high")[0] == EXIT_OK
    assert run(capsys, "audit", target, "--fail-on", "medium")[0] == EXIT_FINDINGS


def test_missing_corpus_exits_two(capsys, fixtures_dir):
    code, _, err = run(capsys, "audit", str(fixtures_dir / "does-not-exist"))
    assert code == EXIT_ERROR
    assert "does not exist" in err


def test_bad_severity_exits_two(capsys, fixtures_dir):
    code, _, err = run(capsys, "audit", str(fixtures_dir / "sound"), "--fail-on", "urgent")
    assert code == EXIT_ERROR
    assert "severity" in err


def test_bad_max_depth_exits_two(capsys, fixtures_dir):
    code, _, err = run(capsys, "audit", str(fixtures_dir / "sound"), "--max-depth", "0")
    assert code == EXIT_ERROR
    assert "max-depth" in err


def test_corpus_file_instead_of_directory_exits_two(capsys, fixtures_dir):
    code, _, err = run(capsys, "audit", str(fixtures_dir / "sound" / "corpus.json"))
    assert code == EXIT_ERROR
    assert "not a directory" in err


# -- output modes -----------------------------------------------------------


def test_json_mode_emits_parsable_json(capsys, fixtures_dir):
    _, out, _ = run(capsys, "audit", str(fixtures_dir / "vulnerable"), "--json")
    payload = json.loads(out)
    assert payload["summary"]["score"] == 0
    assert payload["findings"]


def test_mermaid_mode_emits_a_flowchart(capsys, fixtures_dir):
    _, out, _ = run(capsys, "audit", str(fixtures_dir / "sound"), "--mermaid")
    assert out.startswith("flowchart TD")


def test_graph_subcommand_matches_mermaid_mode(capsys, fixtures_dir):
    _, a, _ = run(capsys, "graph", str(fixtures_dir / "sound"))
    _, b, _ = run(capsys, "audit", str(fixtures_dir / "sound"), "--mermaid")
    assert a == b


def test_output_file_is_written(capsys, tmp_path, fixtures_dir):
    dest = tmp_path / "report.txt"
    code, out, _ = run(capsys, "audit", str(fixtures_dir / "sound"), "--output", str(dest))
    assert code == EXIT_OK
    assert out == ""
    assert "GRADE A" in dest.read_text(encoding="utf-8")


def test_max_depth_flag_changes_findings(capsys, fixtures_dir):
    _, out, _ = run(
        capsys, "audit", str(fixtures_dir / "deepchain"), "--max-depth", "2", "--json",
        "--fail-on", "none",
    )
    subjects = {f["subject"] for f in json.loads(out)["findings"] if f["code"] == "TP04"}
    assert subjects == {"tier3", "tier4"}


def test_taxonomy_override_reclassifies_a_tool(capsys, tmp_path, fixtures_dir):
    """Declaring Read inert must remove the working-tree laundering findings."""
    tax = tmp_path / "tax.json"
    tax.write_text(
        json.dumps({"tools": {"Read": {"ingest": None, "effect": False, "risk": "low"}}}),
        encoding="utf-8",
    )
    _, out, _ = run(
        capsys, "audit", str(fixtures_dir / "vulnerable"), "--json",
        "--taxonomy", str(tax), "--fail-on", "none",
    )
    findings = json.loads(out)["findings"]
    local = [f for f in findings if f["code"] == "FL01" and f["subject"].endswith("agents")]
    assert not local


def test_explain_lists_and_describes(capsys):
    _, listing, _ = run(capsys, "explain")
    assert "AU07" in listing and "FL01" in listing
    _, one, _ = run(capsys, "explain", "AU07")
    assert "delegation" in one.lower()


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
