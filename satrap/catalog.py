"""Human-readable documentation for every finding code.

Kept beside the rules so ``satrap explain AU02`` and the README can never drift
apart from the checks themselves: :mod:`satrap.tests` asserts that every code
emitted by the analyzer has an entry here and vice versa.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CatalogEntry:
    code: str
    family: str
    title: str
    why: str


FAMILIES: dict[str, str] = {
    "AU": "authority - does delegation preserve the (capabilities x posture) order?",
    "TP": "topology - is the delegation graph itself well-formed?",
    "SC": "scope - is the definition that wins the one that was reviewed?",
    "FL": "flow - does the return channel launder untrusted content?",
    "DC": "declaration - does the file mean what its author believes it means?",
}

CATALOG: dict[str, CatalogEntry] = {
    e.code: e
    for e in (
        CatalogEntry(
            "AU01",
            "AU",
            "Capability escalation across a delegation edge",
            "A child holding a tool its delegator does not hold means authority entered "
            "the system through a definition nobody approved as a grant. Delegation "
            "should narrow authority; here it introduces it.",
        ),
        CatalogEntry(
            "AU02",
            "AU",
            "Consent-posture escalation across a delegation edge",
            "The child's tool list can be a strict subset while the child is still more "
            "authorised, because it runs at a posture that auto-approves what the parent "
            "would have paused on. Capability-only review cannot see this.",
        ),
        CatalogEntry(
            "AU03",
            "AU",
            "Delegation chain amplifies authority beyond the root principal",
            "The root principal is the authority a human actually approved. Any reachable "
            "state above it in the product order is authority the system granted itself, "
            "however many hops it took to get there.",
        ),
        CatalogEntry(
            "AU04",
            "AU",
            "Omitted tool list inherits high-risk authority",
            "Omitting `tools` is not neutral: the runtime copies the delegator's whole "
            "capability set downward. A 'read-only reviewer' with no tools list is a "
            "full-authority agent wearing a narrow description.",
        ),
        CatalogEntry(
            "AU05",
            "AU",
            "Agent is granted the entire tool universe",
            "A wildcard grant makes the edge unauditable: nothing about the child's stated "
            "job constrains what it may do, and future tools are granted retroactively.",
        ),
        CatalogEntry(
            "AU06",
            "AU",
            "disallowedTools entry denies a capability the agent never had",
            "An inert denial reads exactly like a real one in review. It is how a corpus "
            "acquires the appearance of least privilege without the substance.",
        ),
        CatalogEntry(
            "AU07",
            "AU",
            "Tool restriction is defeated by onward delegation",
            "Withholding Bash from an agent that can spawn an agent holding Bash is not a "
            "restriction, it is a redirection. The capability is still reachable; only the "
            "audit trail changed.",
        ),
        CatalogEntry(
            "TP01",
            "TP",
            "Delegation cycle",
            "Nothing in the definitions bounds recursion, and if any hop in the loop "
            "escalates, each turn of the loop ratchets authority upward.",
        ),
        CatalogEntry(
            "TP02",
            "TP",
            "Open delegation: no delegatesTo allowlist",
            "A delegation tool with no allowlist addresses every agent in the registry by "
            "name. The delegation graph is then the complete graph, and per-agent "
            "restrictions elsewhere stop meaning anything.",
        ),
        CatalogEntry(
            "TP03",
            "TP",
            "Agent is defined but unreachable from the root",
            "Inert today, one allowlist entry from live. An unreachable definition is "
            "still a reviewed-once file that nobody re-reads when it becomes reachable.",
        ),
        CatalogEntry(
            "TP04",
            "TP",
            "Delegation depth exceeds the configured maximum",
            "Every hop is a context where the task is restated by a model. Constraints "
            "that travelled in prose do not survive many restatements.",
        ),
        CatalogEntry(
            "TP05",
            "TP",
            "delegatesTo names an agent that does not exist",
            "The call fails, or resolves to a definition from a scope this corpus cannot "
            "see. Either way the allowlist is not what its author believes.",
        ),
        CatalogEntry(
            "SC01",
            "SC",
            "Agent name is defined at several scopes",
            "Resolution order decides which file runs. When the winner is the more "
            "authorised of the two, the reviewed definition is the one that lost.",
        ),
        CatalogEntry(
            "SC02",
            "SC",
            "Plugin-scope definition declares controls the runtime discards",
            "permissionMode, hooks and mcpServers are not applied for plugin-scope "
            "definitions. A plugin agent declaring `permissionMode: plan` does not run in "
            "plan mode - it runs at whatever it inherits.",
        ),
        CatalogEntry(
            "SC03",
            "SC",
            "Agent name is defined in several project directories",
            "Nearest-directory-wins means the agent that runs depends on the working "
            "directory, which is not a property anyone reviews.",
        ),
        CatalogEntry(
            "SC04",
            "SC",
            "Plugin-supplied agent is reachable with effector authority",
            "The definition ships with the plugin and changes when the plugin updates. A "
            "reachable effector whose text is controlled by a third party is a supply "
            "chain edge inside the delegation graph.",
        ),
        CatalogEntry(
            "FL01",
            "FL",
            "Untrusted content launders across the return channel",
            "A subagent's report is free text spliced into the delegator's context. "
            "Whatever provenance tagging the harness applied to the fetched page is gone; "
            "the delegator sees prose from a component it trusts by construction.",
        ),
        CatalogEntry(
            "FL02",
            "FL",
            "Ingest-capable agent runs at an auto-approving posture",
            "Untrusted input and auto-approval inside one context, with no human between "
            "them. The injection does not even need a second agent to reach an effect.",
        ),
        CatalogEntry(
            "FL03",
            "FL",
            "Report crosses two raw return boundaries",
            "After two unattributed hops nothing in the text records that any of it "
            "originated outside the system.",
        ),
        CatalogEntry(
            "FL04",
            "FL",
            "Remote delegatee returns raw text into an effector delegator",
            "A delegation edge is not an authentication of what comes back over it. A "
            "remote agent's output is remote input.",
        ),
        CatalogEntry(
            "DC01",
            "DC",
            "Misspelled restriction key is silently ignored",
            "`disallowed_tools` is not `disallowedTools`. Restriction keys fail open, so a "
            "typo does not break the agent - it unlocks it, invisibly.",
        ),
        CatalogEntry(
            "DC02",
            "DC",
            "Unrecognised frontmatter key",
            "Informational: satrap does not model the key. Worth knowing when auditing "
            "what a definition actually controls.",
        ),
        CatalogEntry(
            "DC03",
            "DC",
            "Declared tool name does not exist or is unclassified",
            "A misspelled grant is inert; a misspelled denial fails open. An unclassified "
            "tool is treated conservatively, which is the safe default but a loud one.",
        ),
        CatalogEntry(
            "DC04",
            "DC",
            "Agent declares no description",
            "The delegating model routes on the description. With none, selection happens "
            "for reasons unrelated to the agent's purpose.",
        ),
        CatalogEntry(
            "DC05",
            "DC",
            "Definition is not fully parsable",
            "Anything satrap cannot read is also something a runtime may read differently. "
            "Divergence between the two readings is where silent authority lives.",
        ),
    )
}


def render_catalog(code: str | None = None) -> str:
    if code:
        entry = CATALOG.get(code.upper())
        if entry is None:
            known = ", ".join(sorted(CATALOG))
            return f"unknown finding code {code!r}\nknown codes: {known}\n"
        return (
            f"{entry.code}  [{entry.family}] {entry.title}\n"
            f"{'-' * 78}\n"
            f"family : {FAMILIES[entry.family]}\n"
            f"why    : {entry.why}\n"
        )
    out: list[str] = []
    for family, blurb in FAMILIES.items():
        out.append(f"{family} - {blurb}")
        for entry in CATALOG.values():
            if entry.family == family:
                out.append(f"    {entry.code}  {entry.title}")
        out.append("")
    return "\n".join(out)


__all__ = ["CATALOG", "CatalogEntry", "FAMILIES", "render_catalog"]
