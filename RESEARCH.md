# RESEARCH — Development Experiment 034 (2026-08-18)

The signals that produced satrap, gathered in a sweep across arXiv, the MCP
specification blog, GitHub Trending, Hacker News, and vendor/analyst writeups.

## The signal that decided it

**1. [Capability Gates Are Not Authorization: Confused-Deputy Failures in LLM Agent Frameworks](https://arxiv.org/pdf/2606.28679)**
The paper's distinction is the one satrap is built on: capability gates decide
*what tools exist*, authorization decides *who may use them and when*. Agent
frameworks implement the first and are reviewed as though they implemented the
second. This is precisely why a tool-list subset check is unsound, and why
satrap's authority is a pair rather than a set.

**2. [Security Considerations for Multi-agent Systems](https://arxiv.org/pdf/2603.09002)** —
names privilege abuse, chain-of-custody failure, and cascading compromise as
distinct risks of *delegation*, not of any one channel. Chain-of-custody
failure is `FL03`; privilege abuse across a hop is `AU01`/`AU02`.

**3. [Fixing AI Agent Delegation for Secure Chains (CSA)](https://cloudsecurityalliance.org/blog/2026/03/25/control-the-chain-secure-the-system-fixing-ai-agent-delegation)
and the [Microsoft Agent Governance Toolkit's delegation chains](https://microsoft.github.io/agent-governance-toolkit/tutorials/23-delegation-chains/)** —
both state the design principle explicitly: *delegation chains enforce
monotonic scope narrowing; authority can only decrease, never increase*. Both
enforce it with runtime tokens carrying a `parent_hash`. Nobody checks whether
the definitions on disk satisfy it before anything runs. That gap is the
experiment.

**4. [Confused Deputy Attacks on Autonomous AI Agents (CSA)](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-agent-confused-deputy-prompt-injection/)
and [Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems](https://arxiv.org/pdf/2410.07283)** —
the laundering mechanism stated directly: untrusted agents act as confused
deputies, "laundering the adversary's requests so they appear as trusted
outputs of trusted agents", because inter-agent communication is trusted and
unfiltered while tool results are not. That asymmetry — a fetched page is
tagged untrusted, the same content relayed by a subagent is not — is `FL01`.

## Supporting signals

**5. [Claude Code subagents documentation reference (2026)](https://thepromptshelf.dev/blog/claude-code-subagents-official-documentation-reference-2026/)** —
three facts that became three checks. Subagents *inherit tools by default*
(`AU04`: omission copies authority downward). Resolution precedence is
`managed > CLI > nearest project > user > plugin` (`SC01`/`SC03`). And
**plugin definitions do not apply `hooks`, `mcpServers`, or `permissionMode`
from their frontmatter** (`SC02`) — a declared restriction that silently does
not exist is the cleanest possible instance of the declared-vs-effective gap.

**6. [Malicious Agent Skills in the Wild: A Large-Scale Security Empirical Study](https://arxiv.org/html/2602.06547v1)
and [SKILL.md Agent Context Poisoning (CSA)](https://labs.cloudsecurityalliance.org/research/csa-research-note-skill-md-agent-context-poisoning-20260506/)** —
an audit of 22,511 skills found 140,963 issues; Snyk's ToxicSkills found prompt
injection in 36% of skills tested. The agent-definition corpus is now a
supply-chain surface, which is why `SC04` treats a reachable plugin-supplied
effector as a finding in its own right.

**7. Self-propagating payloads across agents (Anthropic/EPFL preprint, 2026-08-10)**, via
[Hacker News coverage](https://news.ycombinator.com/) — payloads spreading
between agents through the editable state files harnesses use to carry context
between sessions, tested in a simulated six-agent collaboration. Propagation
needs an *edge*; satrap enumerates the edges. Notably, the same paper reports a
one-paragraph system-prompt warning cut spread to near zero — the cheap fix is
attribution, which is what the `FL01` remediation proposes.

**8. [Agent Audit: A Security Analysis System for LLM Agent Applications](https://arxiv.org/html/2603.22853v1)** —
static analysis of agent *application code* against the ASI categories.
Complementary and disjoint: it reads the program, satrap reads the agent
definitions the program loads.

**9. [Taming Various Privilege Escalation in LLM-Based Agent Systems: A Mandatory Access Control Framework](https://arxiv.org/html/2601.11893v1)
and the SEAgent "System View" graph** — runtime enforcement via a live graph of
agents/tools with policy subgraph matching. Confirms the graph formulation is
the right one and confirms the gap: these need a running system.

**10. [The 2026-07-28 MCP Specification](https://blog.modelcontextprotocol.io/posts/2026-07-28/)** —
the stateless core, the extensions framework (SEP-2133), Tasks moving to an
extension (SEP-2663), and the deprecation of roots/sampling/logging (SEP-2577).
Considered and rejected as this experiment's subject: experiments 011–030
already cover the MCP channel surface densely, and a spec-conformance auditor
would have been the eighteenth of its kind in this series.

**11. [OpenAI Agents SDK orchestration](https://openai.github.io/openai-agents-python/multi_agent/)
and [A2A delegation](https://www.mindstudio.ai/blog/what-is-a2a-agent-to-agent-protocol)** —
handoffs transfer control *and conversation state* to a specialist; A2A extends
delegation across vendors. Two dialects for one plane, which is why satrap
accepts `handoffs` as an alias for `delegatesTo` and treats an `endpoint` as a
trust boundary (`FL04`).

**12. GitHub Trending, early August 2026** ([digest](https://startupcorners.com/digest/devtools-digest-2026-08-06)) —
dominated by agent-skills repositories and `uber/ADR`, an enterprise agent
security tool. The commentary that stuck: 2026 is "less about building the
first agent and more about making agents production-grade", with memory,
security and orchestration named as the hard parts.

**13. [CVE-2026-21520](https://www.scworld.com/perspective/after-the-identity-fix-mcps-confused-deputy-problem)** —
a CVE assigned to an indirect prompt injection in Copilot Studio (April 2026),
described as highly unusual for an agentic platform. Confused-deputy flows in
multi-agent products are now tracked as vulnerabilities, not as design quirks.

**14. [Anthropic: how we contain Claude](https://www.anthropic.com/engineering/how-we-contain-claude)
and [auto-mode reporting](https://www.helpnetsecurity.com/2026/08/10/anthropic-claude-code-auto-mode/)** —
containment is moving toward model-reviewed actions by default. Whatever
reviews an action needs to know which authority it is running under; on a
delegation chain that is a property of the whole path, not of one definition.

## Candidates considered and rejected

- **An MCP extensions-negotiation auditor (SEP-2133).** Real, but the
  seventeenth MCP-channel entry in a series that has done eleven consecutively.
- **A hook-configuration auditor** (the shell commands a harness runs around
  tool calls). Strong, and adjacent to `#032 warrant`; the delegation plane won
  because nothing in the series touches inter-agent structure at all.
- **A skills-vs-subagent routing analyzer.** Too close to `#003 skill-collider`.
- **A runtime delegation monitor.** Would need a live agent system, external
  APIs, and a model — out of scope for one offline run, and already the crowded
  half of the field.
