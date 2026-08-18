"""satrap - a static auditor for the agent delegation plane.

A satrap was a provincial governor of the Persian empire: authority delegated
outward from a centre that could not see what was being done with it.  The
failure mode was structural rather than personal - the further authority
travelled from the throne, the less the throne could tell what it had actually
authorised.

That is the plane this tool audits.  Not what a server sends an agent, and not
what an agent writes for itself, but what an agent *delegates to another agent*:
who may spawn whom, holding what authority, and what comes back over the return
channel.
"""

from __future__ import annotations

__version__ = "0.1.0"

from .graph import build_graph
from .loaders import load_corpus
from .rules import analyze

__all__ = ["__version__", "analyze", "build_graph", "load_corpus"]
