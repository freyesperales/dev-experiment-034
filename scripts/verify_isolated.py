"""Prove satrap runs with nothing but the standard library.

Run with any Python 3.11+ interpreter from the project root:

    python scripts/verify_isolated.py

It imports every satrap module, audits all three fixtures end to end, and then
asserts that nothing outside the standard library and the satrap package itself
got imported along the way.  That is the strongest form the "no dependencies"
claim can take: not "the lockfile is empty", but "the process never loaded
anything else".
"""

from __future__ import annotations

import importlib
import io
import pkgutil
import sys
import sysconfig
from contextlib import redirect_stdout
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

def _stdlib_roots() -> set[Path]:
    """Every directory the standard library legitimately lives in.

    Not just ``stdlib``: C extension modules that ship with CPython land in
    ``platstdlib`` (POSIX) or ``<base_prefix>/DLLs`` (Windows), and a check
    that omits them reports ``_bz2`` as a third-party dependency.
    """
    roots: set[Path] = set()
    for key in ("stdlib", "platstdlib"):
        path = sysconfig.get_paths().get(key)
        if path:
            roots.add(Path(path).resolve())
    for extra in (Path(sys.base_prefix) / "DLLs", Path(sys.base_prefix) / "lib"):
        if extra.is_dir():
            roots.add(extra.resolve())
    return roots


STDLIB = _stdlib_roots()
BASELINE = set(sys.modules)


def main() -> int:
    import satrap

    for info in pkgutil.iter_modules(satrap.__path__):
        importlib.import_module(f"satrap.{info.name}")

    from satrap.cli import main as cli_main

    for fixture, expected_exit in (
        ("sound", 0),
        ("deepchain", 0),
        ("vulnerable", 1),
    ):
        target = str(PROJECT / "fixtures" / fixture)
        for argv in (
            ["audit", target],
            ["audit", target, "--json"],
            ["audit", target, "--mermaid"],
            ["graph", target],
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli_main(argv)
            if argv[0] == "audit" and len(argv) == 2 and code != expected_exit:
                print(f"FAIL {fixture} {argv}: exit {code}, expected {expected_exit}")
                return 1
            if not buf.getvalue().strip():
                print(f"FAIL {fixture} {argv}: produced no output")
                return 1

    foreign: list[str] = []
    for name, module in sorted(sys.modules.items()):
        if name in BASELINE or module is None:
            continue
        file = getattr(module, "__file__", None)
        if not file:
            continue  # builtin / namespace package
        path = Path(file).resolve()
        if path.is_relative_to(PROJECT):
            continue
        if any(path.is_relative_to(root) for root in STDLIB):
            continue
        foreign.append(f"{name} ({path})")

    if foreign:
        print("FAIL: non-stdlib imports detected:")
        for f in foreign:
            print("   -", f)
        return 1

    print(f"OK  interpreter : {sys.executable}")
    print(f"OK  satrap      : {satrap.__version__}")
    print("OK  all three fixtures audited in every output mode")
    print("OK  zero non-stdlib imports")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
