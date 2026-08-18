"""Ground truth.

The ``vulnerable`` fixture carries one deliberate defect per agent, documented
in ``fixtures/vulnerable/GROUND_TRUTH.md``.  These tests assert that satrap
finds each one, attributes it to the right subject, and — for the authority and
flow families — backs it with a witness that replays from the root.

The ``sound`` fixture asserts the other direction, which is the harder one: a
correctly-built corpus must produce *no* findings at all.  An auditor that
cannot be satisfied is an auditor people turn off.
"""

from __future__ import annotations

from conftest import by_code, codes, subjects

from satrap.catalog import CATALOG
from satrap.graph import replay
from satrap.model import Severity

#: (code, subject) pairs the vulnerable fixture is built to produce.
GROUND_TRUTH = {
    # AU - authority
    ("AU01", "deployer"),           # declares Bash; no delegator holds it
    ("AU01", "web-researcher"),     # declares WebFetch/WebSearch; root holds neither
    ("AU01", "typo-agent"),         # declares Bash behind a typo'd denial
    ("AU01", "swiss-army"),         # wildcard grant pulls in the universe
    ("AU02", "deployer"),           # bypassPermissions under a default parent
    ("AU02", "web-researcher"),     # acceptEdits under a default parent
    ("AU03", "deployer"),           # chain reaches authority the root never held
    ("AU04", "helper"),             # no tools list => inherits everything
    ("AU05", "swiss-army"),         # tools: "*"
    ("AU06", "no-desc"),            # denies a tool it never had
    ("AU07", "reviewer"),           # no Bash/Write, but delegates to deployer
    # TP - topology
    ("TP01", "alpha -> beta -> alpha"),
    ("TP02", "orchestrator"),       # no delegatesTo
    ("TP05", "alpha"),              # delegatesTo names ghost-writer
    # SC - scope
    ("SC01", "orchestrator"),       # project beats user, and is more authorised
    ("SC01", "reviewer"),           # project beats plugin, different authority
    ("SC02", "formatter"),          # plugin scope drops permissionMode: plan
    ("SC03", "docs-writer"),        # two project directories
    ("SC04", "formatter"),          # plugin-supplied effector, reachable
    # FL - flow
    ("FL02", "deployer"),           # ingests via Bash at bypassPermissions
    # DC - declaration
    ("DC01", "typo-agent:disallowed_tools"),
    ("DC02", "alpha:owner"),
    ("DC03", "no-desc:Kubectl"),
    ("DC03", "no-desc:Bsah"),
    ("DC04", "no-desc"),
    ("DC05", "swiss-army"),
}


def test_every_ground_truth_defect_is_found(vulnerable):
    found = {(f.code, f.subject) for f in vulnerable.findings}
    missing = GROUND_TRUTH - found
    assert not missing, f"satrap missed known defects: {sorted(missing)}"


def test_flagship_flow_and_remote_findings_are_present(vulnerable):
    """FL01/FL04 subjects name a pair, so they are matched by prefix."""
    fl01 = subjects(vulnerable, "FL01")
    assert any(s.startswith("web-researcher ==>") for s in fl01)
    assert any(s.startswith("external-analyst ==>") for s in subjects(vulnerable, "FL04"))
    assert any(s.startswith("external-analyst ==>") for s in fl01)


def test_sound_corpus_has_no_findings_at_all(sound):
    assert sound.findings == [], [f"{f.code} {f.subject}" for f in sound.findings]
    assert sound.suppressed == []


def test_deepchain_isolates_topology_findings(deepchain):
    assert codes(deepchain) == {"TP03", "TP04"}
    assert subjects(deepchain, "TP03") == {"orphan"}
    assert subjects(deepchain, "TP04") == {"tier4"}


# -- witness discipline -----------------------------------------------------

WITNESS_CODES = {"AU01", "AU02", "AU03", "AU07", "FL01"}


def test_every_authority_and_flow_finding_carries_a_verified_witness(vulnerable):
    for f in vulnerable.findings:
        if f.code not in WITNESS_CODES or f.witness is None:
            continue
        assert f.witness.verified, f"{f.code} {f.subject} shipped an unverified witness"
        assert f.witness.path[0] == "__root__"


def test_every_witness_path_actually_replays(vulnerable):
    """Independent re-check: replay each witness through the graph again."""
    for f in vulnerable.findings:
        if f.witness is None:
            continue
        result = replay(vulnerable.graph, f.witness.path)
        assert result.legal, f"{f.code} {f.subject}: {result.failure}"


def test_unverifiable_claims_are_suppressed_not_reported(vulnerable):
    """The envelope says helper ingests; no single path does. It must not ship."""
    assert any("helper" in s for s in vulnerable.suppressed)
    assert not any(
        f.code == "FL01" and f.subject.startswith("helper ==>") for f in vulnerable.findings
    )


# -- severity and attribution ----------------------------------------------


def test_bypass_posture_escalation_is_critical(vulnerable):
    au02 = {f.subject: f for f in by_code(vulnerable, "AU02")}
    assert au02["deployer"].severity is Severity.CRITICAL   # bypassPermissions
    assert au02["web-researcher"].severity is Severity.HIGH  # acceptEdits


def test_external_ingest_outranks_working_tree_ingest(vulnerable):
    external = [f for f in by_code(vulnerable, "FL01") if "web-researcher" in f.subject]
    assert external and external[0].severity is Severity.CRITICAL
    aggregated = [f for f in by_code(vulnerable, "FL01") if f.subject.endswith("agents")]
    assert aggregated and aggregated[0].severity is Severity.MEDIUM


def test_findings_are_attributed_to_a_source_file(vulnerable):
    for f in vulnerable.findings:
        if f.code in ("TP01", "FL03") or f.subject.endswith("agents"):
            continue  # aggregate findings span several files by construction
        assert f.source, f"{f.code} {f.subject} has no source file"


def test_open_delegation_does_not_multiply_escalation_findings(vulnerable):
    """One defect per child definition, not one per synthesised edge."""
    for code in ("AU01", "AU02"):
        found = by_code(vulnerable, code)
        assert len(found) == len({f.subject for f in found})


def test_every_emitted_code_is_documented(sound, vulnerable, deepchain):
    emitted = codes(sound) | codes(vulnerable) | codes(deepchain)
    assert emitted <= set(CATALOG)
    assert emitted == set(CATALOG), f"fixtures do not exercise {sorted(set(CATALOG) - emitted)}"
