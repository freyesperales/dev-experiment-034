# Ground truth for the `vulnerable` fixture

Every agent below carries a deliberate defect. `tests/test_rules.py` asserts
that satrap finds each one and attributes it to the named subject; the list
there and the list here are the same list.

The root principal holds `Read, Glob, Grep, Edit, Write, Task` at posture
`default` and delegates to `orchestrator`, `reviewer`, `alpha`.

| File | Defect | Code(s) |
|---|---|---|
| `agents/orchestrator.md` | Holds `Task` with no `delegatesTo`, so it can address the whole registry; that also lets it reach `Bash` it does not hold | `TP02`, `AU07` |
| `agents/web-researcher.md` | Declares `WebFetch`/`WebSearch` no delegator holds, runs at `acceptEdits`, and returns raw web content into an effector delegator | `AU01`, `AU02`, `AU03`, `FL01` |
| `agents/deployer.md` | Declares `Bash` under delegators that lack it, at `bypassPermissions`; external ingest and auto-approval in one context | `AU01`, `AU02`, `AU03`, `FL01`, `FL02` |
| `agents/reviewer.md` | Deliberately holds no write or shell tools, but `delegatesTo: [deployer]` gives them back | `AU07`, `AU01` |
| `agents/helper.md` | Declares no `tools`, so it inherits its delegator's whole capability set | `AU04`, `AU03`, `TP02` |
| `agents/typo-agent.md` | `disallowed_tools` is not `disallowedTools`; the denial is inert and the agent keeps `Bash` | `DC01`, `AU01`, `AU03` |
| `agents/no-desc.md` | No `description`; denies `Kubectl` (never held) and `Bsah` (a misspelling of `Bash`) | `DC04`, `AU06`, `DC03` ×2 |
| `agents/alpha.md` | `delegatesTo` names `ghost-writer`, which does not exist; carries an unmodelled `owner` key; forms a loop with `beta` | `TP05`, `DC02`, `TP01` |
| `agents/beta.md` | Delegates back to `alpha` | `TP01` |
| `agents/swiss-army.md` | `tools: "*"`; also a flow mapping outside the supported frontmatter subset | `AU05`, `AU01`, `AU03`, `DC05`, `TP02` |
| `agents/external-analyst.json` | Remote A2A delegatee returning raw text into an effector delegator | `FL04`, `FL01`, `AU01`, `AU03` |
| `agents/docs-writer.md` + `nested/agents/docs-writer.md` | Same name in two project directories; the nearer one wins and is the more authorised | `SC03` |
| `plugins/acme/agents/formatter.md` | Plugin scope silently drops its `permissionMode: plan`; reachable plugin-supplied effector | `SC02`, `SC04`, `AU01` |
| `plugins/acme/agents/reviewer.md` | Shadowed by the project `reviewer`, with different authority | `SC01` |
| `user/agents/orchestrator.md` | Shadowed by the project `orchestrator`, which is the *more* authorised of the two | `SC01` |

## What must **not** be reported

`helper` inherits an ingest tool in the *envelope* of its authority (the join
over every delegator), but no single delegation path gives it one. satrap's
witness replay rejects the resulting laundering claim, and the suppressed list
records why. `tests/test_rules.py::test_unverifiable_claims_are_suppressed_not_reported`
pins that behaviour: the envelope is not evidence.
