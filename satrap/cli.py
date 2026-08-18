"""Command-line interface.

Exit codes are the contract for CI use:

``0``  clean, or all findings below the ``--fail-on`` threshold
``1``  at least one finding at or above the threshold
``2``  the corpus could not be loaded / usage error
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .catalog import render_catalog
from .graph import build_graph
from .loaders import CorpusError, load_corpus
from .model import Severity, parse_severity
from .report import render_mermaid, render_text, score, to_dict
from .rules import DEFAULT_MAX_DEPTH, analyze
from .taxonomy import Taxonomy, TaxonomyError

LOG = logging.getLogger("satrap")

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="satrap",
        description=(
            "Static auditor for the agent delegation plane: who may spawn whom, "
            "with what authority, and what comes back."
        ),
    )
    parser.add_argument("--version", action="version", version=f"satrap {__version__}")
    parser.add_argument("--debug", action="store_true", help="verbose logging and tracebacks")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="audit a corpus of agent definitions")
    audit.add_argument("corpus", help="directory containing agent definitions")
    audit.add_argument("--json", action="store_true", help="emit the full report as JSON")
    audit.add_argument("--mermaid", action="store_true", help="emit the delegation graph only")
    audit.add_argument(
        "--fail-on",
        default="high",
        help="minimum severity that fails the run (default: high; 'none' never fails)",
    )
    audit.add_argument(
        "--max-depth",
        type=int,
        default=DEFAULT_MAX_DEPTH,
        help=f"maximum acceptable delegation depth (default: {DEFAULT_MAX_DEPTH})",
    )
    audit.add_argument("--taxonomy", help="JSON file overriding the tool taxonomy")
    audit.add_argument("--output", help="write the report to a file instead of stdout")
    audit.add_argument("--verbose", action="store_true", help="include the suppressed list")

    graph_cmd = sub.add_parser("graph", help="print the delegation graph as Mermaid")
    graph_cmd.add_argument("corpus")
    graph_cmd.add_argument("--taxonomy")

    explain = sub.add_parser("explain", help="describe a finding code, or list them all")
    explain.add_argument("code", nargs="?")

    return parser


def _load(corpus_path: str, taxonomy_path: str | None):
    corpus = load_corpus(corpus_path)
    if taxonomy_path:
        corpus.taxonomy = Taxonomy.load(taxonomy_path)
    LOG.debug(
        "loaded %d definitions, %d in the tool universe",
        len(corpus.agents),
        len(corpus.universe),
    )
    return corpus


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.WARNING,
        format="satrap: %(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    if args.command == "explain":
        sys.stdout.write(render_catalog(args.code))
        return EXIT_OK

    try:
        corpus = _load(args.corpus, getattr(args, "taxonomy", None))
        graph = build_graph(corpus)
    except (CorpusError, TaxonomyError) as exc:
        LOG.error("%s", exc)
        if args.debug:
            raise
        return EXIT_ERROR
    except OSError as exc:
        LOG.error("i/o error reading the corpus: %s", exc)
        if args.debug:
            raise
        return EXIT_ERROR

    if args.command == "graph":
        analysis = analyze(graph)
        sys.stdout.write(render_mermaid(analysis))
        return EXIT_OK

    try:
        threshold: Severity | None
        threshold = None if args.fail_on.lower() == "none" else parse_severity(args.fail_on)
    except ValueError as exc:
        LOG.error("%s", exc)
        return EXIT_ERROR

    if args.max_depth < 1:
        LOG.error("--max-depth must be at least 1")
        return EXIT_ERROR

    analysis = analyze(graph, max_depth=args.max_depth)

    if args.mermaid:
        payload = render_mermaid(analysis)
    elif args.json:
        payload = json.dumps(to_dict(analysis), indent=2, sort_keys=False) + "\n"
    else:
        payload = render_text(analysis, verbose=args.verbose)

    if args.output:
        try:
            Path(args.output).write_text(payload, encoding="utf-8")
        except OSError as exc:
            LOG.error("cannot write %s: %s", args.output, exc)
            return EXIT_ERROR
    else:
        sys.stdout.write(payload)

    if threshold is None:
        return EXIT_OK
    failing = [f for f in analysis.findings if f.severity >= threshold]
    if failing:
        sc = score(analysis.findings)
        LOG.debug("score %d (%s) with %d failing findings", sc.value, sc.grade, len(failing))
        return EXIT_FINDINGS
    return EXIT_OK


def entrypoint() -> None:  # pragma: no cover - thin wrapper
    sys.exit(main())


__all__ = ["EXIT_ERROR", "EXIT_FINDINGS", "EXIT_OK", "build_parser", "main"]
