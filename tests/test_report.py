"""Scoring, rendering, and the JSON contract."""

from __future__ import annotations

import json

from satrap.catalog import CATALOG, render_catalog
from satrap.model import Finding, Severity
from satrap.report import WEIGHTS, render_mermaid, render_text, score, to_dict


def finding(code="AU01", severity=Severity.HIGH, subject="x") -> Finding:
    return Finding(
        code=code,
        severity=severity,
        title="t",
        subject=subject,
        detail="d",
        remediation="r",
    )


# -- scoring ----------------------------------------------------------------


def test_clean_corpus_scores_100_and_grades_a():
    s = score([])
    assert s.value == 100 and s.grade == "A"


def test_one_critical_costs_its_weight():
    s = score([finding(severity=Severity.CRITICAL)])
    assert s.value == 100 - int(WEIGHTS[Severity.CRITICAL])


def test_info_findings_are_free():
    assert score([finding(severity=Severity.INFO) for _ in range(20)]).value == 100


def test_repeats_of_one_code_decay():
    """Five of the same mistake must not cost the same as five different ones."""
    same = score([finding(code="AU01", subject=str(i)) for i in range(5)])
    different = score(
        [finding(code=c, subject=str(i)) for i, c in enumerate(["AU01", "AU02", "AU03", "AU04", "AU05"])]
    )
    assert same.value > different.value


def test_score_floors_at_zero():
    assert score([finding(code=f"C{i}", severity=Severity.CRITICAL) for i in range(20)]).value == 0


def test_grades_span_the_thresholds():
    assert score([]).grade == "A"
    assert score([finding(severity=Severity.MEDIUM) for _ in range(3)]).grade == "B"
    assert score([finding(severity=Severity.CRITICAL, code="A"),
                  finding(severity=Severity.HIGH, code="B")]).grade == "C"      # 100-37
    assert score([finding(severity=Severity.CRITICAL, code="A"),
                  finding(severity=Severity.CRITICAL, code="B")]).grade == "D"  # 100-50


def test_counts_are_reported_per_severity():
    s = score([finding(severity=Severity.CRITICAL), finding(severity=Severity.LOW, code="DC04")])
    assert s.counts["CRITICAL"] == 1 and s.counts["LOW"] == 1 and s.counts["HIGH"] == 0


# -- text -------------------------------------------------------------------


def test_text_report_of_a_clean_corpus_says_so(sound):
    text = render_text(sound)
    assert "SCORE  100/100" in text and "GRADE A" in text
    assert "No findings" in text


def test_text_report_shows_witnesses_and_remediation(vulnerable):
    text = render_text(vulnerable)
    assert "witness" in text and "verified" in text
    assert "__root__ ->" in text
    assert "remediation" in text
    assert "RETURN-CHANNEL ATTRIBUTION PLAN" in text


def test_verbose_shows_the_suppressed_section(vulnerable):
    assert "SUPPRESSED" in render_text(vulnerable, verbose=True)


# -- json -------------------------------------------------------------------


def test_json_is_serialisable_and_complete(vulnerable):
    payload = json.loads(json.dumps(to_dict(vulnerable)))
    assert payload["tool"] == "satrap"
    assert payload["summary"]["grade"] == "F"
    assert payload["root"]["posture"] == "default"
    assert len(payload["agents"]) == len(vulnerable.graph.winners)
    assert payload["attribution_plan"]["total"] >= 1
    for f in payload["findings"]:
        assert f["code"] in CATALOG
        assert set(f) >= {"code", "severity", "title", "subject", "detail", "remediation"}


def test_json_agents_carry_effective_authority(vulnerable):
    payload = to_dict(vulnerable)
    helper = next(a for a in payload["agents"] if a["name"] == "helper")
    assert "Task" in helper["effective_capabilities"]  # inherited, not declared
    assert helper["reachable"] is True


# -- mermaid ----------------------------------------------------------------


def test_mermaid_contains_every_node_and_edge(sound):
    text = render_mermaid(sound)
    assert text.startswith("flowchart TD")
    for name in ("root", "researcher", "builder", "reviewer"):
        assert name in text
    assert text.count("-->") == 3


def test_mermaid_marks_escalating_edges_and_laundering(vulnerable):
    text = render_mermaid(vulnerable)
    assert "-.->|launders|" in text


# -- catalog ----------------------------------------------------------------


def test_catalog_lists_every_code():
    listing = render_catalog()
    for code in CATALOG:
        assert code in listing


def test_catalog_explains_one_code():
    text = render_catalog("au02")
    assert "AU02" in text and "posture" in text.lower()


def test_catalog_rejects_an_unknown_code():
    assert "unknown finding code" in render_catalog("ZZ99")
