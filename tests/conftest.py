"""Shared fixtures: the three corpora, loaded once per session."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from satrap.graph import build_graph  # noqa: E402
from satrap.loaders import load_corpus  # noqa: E402
from satrap.rules import analyze  # noqa: E402

FIXTURES = ROOT / "fixtures"


def _analysis(name: str):
    return analyze(build_graph(load_corpus(FIXTURES / name)))


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture(scope="session")
def sound():
    return _analysis("sound")


@pytest.fixture(scope="session")
def vulnerable():
    return _analysis("vulnerable")


@pytest.fixture(scope="session")
def deepchain():
    return _analysis("deepchain")


def codes(analysis) -> set[str]:
    return {f.code for f in analysis.findings}


def by_code(analysis, code: str) -> list:
    return [f for f in analysis.findings if f.code == code]


def subjects(analysis, code: str) -> set[str]:
    return {f.subject for f in by_code(analysis, code)}
