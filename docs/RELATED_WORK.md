# Related work, and how HEX differs

HEX is not the first autonomous penetration-testing agent, and the comparison is
worth stating plainly because the differences are the contribution. This document
positions HEX against the closest systems and is deliberately honest about what
those systems do better.

---

## ARTEX (the closest and most consequential comparison)

ARTEX is an open-source, multi-agent offensive platform: a Go backend with an
embedded Next.js console and PostgreSQL, originally released in July 2026 and
withdrawn by its author in October 2026 after threat actors adopted it. Because
the code had already spread to thousands of forks, it keeps circulating —
including rebrands (ScopeWeaver), commercial editions (ARTEX PRO) and
trojanised Docker images. The FBI, Google Threat Intelligence, Microsoft and
CrowdStrike have all documented its use in real intrusions
(`FLASH-20261113-001`; "ARTEX and Friends: Enter Agentic Offensive Frameworks").

### How ARTEX works

* **Goal → intents → workers.** A goals agent decomposes the operator's objective;
  a planner continuously reads the state graph and dispatches *intents*; each
  worker claims one intent, runs real tooling (nmap, curl, nc, Impacket, headless
  Chromium), writes results back, and stops. The engine is event-driven: any
  graph change wakes the planner for another round. GTIG counts six specialised
  sub-agents.
* **Two linked graphs.** A global *asset graph* (root_domain / subdomain / ip /
  service / app / endpoint, dedup keys computed by the program) and a per-task
  *exploration graph* (goal / intent / fact / finding / hint connected by
  spawns / derived_from / yields / proves), joined by anchors. The graphs are
  both the state and the memory.
* **LLM-first.** Every planning decision is a model call; the framework ships
  without a model and calls any OpenAI/Anthropic-compatible endpoint. A task
  below roughly 50k tokens cannot even start a worker.
* **Evidence by capture.** A recording MITM proxy with a generated CA and a
  browser extension capture real request/response traffic; a finding can be
  bound to a captured proof, carries a POE level and a verification status
  (verified only when a bound proof plus verbatim quotes support it), and a
  dedicated retester agent re-runs it to conclude Fixed / Still reproducible.
* **Controls:** scope rows, an approval/interception gate with string, regex and
  argv-prefix rules, token and turn budgets, a target noise governor, and
  framing of tool output as untrusted data.

### Side by side

| Dimension | ARTEX | HEX |
| --- | --- | --- |
| Language / stack | Go + Next.js + PostgreSQL | Python + FastAPI + Jinja2/HTMX + SQLite |
| State model | global asset graph + per-task exploration graph, anchors | same dual graph (`hex/kernel/graph.py`), but assets are derived by the program from proven facts and anchors are computed, not reported |
| Retest | dedicated retester agent, per finding | replay specification already inside the evidence; no model, no planning (`hex/kernel/retest.py`) |
| Who decides the next step | An LLM, round after round | A regression search over declared preconditions and effects |
| Role of the model | Planner, goal setter, worker | Perception and goal *proposal* only; the port is a stub here |
| What makes a step legal | Nothing structural — a tool call is allowed unless a gate matches | Schema: parameters must be groundable from facts, effect values must be declared, the verifier must exist |
| What makes a finding true | Bound captured traffic + verbatim quotes + optional retest | A registered verifier function returns `PROVEN` **and** the capture replays byte for byte |
| Refuted claims | Recorded, finding marked unverified | Impossible to keep: a refutation aborts the plan and steers the next one |
| Scope enforcement | Scope rows read by agents; target gate off by default; discovered assets can be auto-added to a task's scope | Kernel-side, default-deny, checked on every parameter of every transport call, plus a preflight refusal of the objective itself |
| Approvals | Gate exists but the public build runs in permission-bypass mode; only a few destructive commands are blocked | Gate applies to any risk level the policy names; deny is the default mode |
| Budgets | Tokens and turns | Steps, cost units, requests, wall clock, replans — enforced by the kernel, not the prompt |
| Audit | Application logs | Append-only hash-chained log; tampering is detectable and the test suite demonstrates it |
| Reproducibility | Not a goal; model nondeterminism per round | Measured: frozen clock + derived nonces + run-independent evidence hashes → 1.000 over repeats |
| Unit of extension | Tools, MCP servers, skills | Capability pack: typed facts + actions + verifiers, so a **new domain** needs no kernel change |
| Concurrency | Many workers in parallel | One agent, sequential plan, deliberately |
| Real exploitation | Webshells, credential harvesting, lateral movement, C2-like tradecraft | Read/observe and authentication only: no payloads, persistence or lateral movement |
| Model economy | ≥1 model call per planning round; a task under ~50k tokens cannot start a worker | local-first gate: 0 model calls for structured goals, ≤2 for a free-text brief, budgeted and audited (`docs/LLM_ECONOMY.md`) |
| Scale | Hundreds of targets, thousands of actions per session | Three lab services, 11 actions, 10 verifiers |
| Evaluation | Incident reports and threat-intel telemetry | Five scenarios with exact ground truth, six declared metrics, 121 tests |

### The one-sentence difference

**ARTEX is LLM-first with guardrails around it; HEX is proof-first with the model
outside the loop.** In ARTEX the model proposes actions and the harness tries to
contain them; in HEX the plan is a path through a typed schema, so an action that
cannot be justified by proven facts — and cannot be verified by code — is not
executable at all.

### What ARTEX shows, and what HEX answers

ARTEX is the strongest available evidence that agentic pentesting works
operationally, and equally strong evidence of what goes wrong without a kernel:

1. **Guardrails are advisory in practice.** The public English build had its
   rules-of-engagement mechanism weakened and ran agents in permission-bypass
   mode; scope grew implicitly as workers discovered assets. HEX's answer is not
   a better worded prompt but a policy engine underneath the transport.
2. **"Verified" means judged, not proven.** A finding is verified when a proof
   and quotes support it. That is evidence-backed and auditable, but the decision
   is still made by an agent reading text. HEX's answer is that the decision is a
   function in the code-owned registry, and the strongest claims survive only if
   they replay.
3. **Capability is not the bottleneck any more; trust is.** ARTEX can do far more
   than HEX will ever do in a lab, yet a security team still cannot answer "why
   should I believe this finding, and can I re-derive it?" mechanically. That
   question is the entire design of HEX.

### What HEX should borrow (honest list)

* **Scheduled retesting.** HEX's retest is on demand, per run. ARTEX's retester is
  a standing concern, and a periodic re-verification of still-open findings is the
  obvious next step now that the replay machinery exists.
* **Traffic capture at the edge** (MITM proxy / browser extension) instead of
  per-adapter normalisation. Powerful for authenticated targets, and it would
  make the pack SDK cheaper to write.
* **Parallel workers.** HEX is sequential; intent claiming with a shared,
  proof-gated world state would be a genuine research extension.

---

## Other neighbours, briefly

| System | Core idea | Relationship to HEX |
| --- | --- | --- |
| **PentAGI** | LLM agent swarm with tool containers, vector memory, autonomous flows | Same LLM-first philosophy as ARTEX; HEX's contrast applies unchanged |
| **Hexstrike** (AI) | MCP-style tool server exposing a large offensive toolset to a model | Complementary: a tool layer, with no planner or verifier of its own. **Naming collision worth knowing** — see below |
| **CAIRN** | Agentic automation of multi-phase intrusion | Same class as ARTEX; also observed in real intrusions by Mandiant |
| **Classic scanners** (Nuclei, ZAP, Burp) | Fixed signature/rule engines, deterministic, explainable | Deterministic like HEX, but they *match* rather than *reason*: no multi-hop plans, and their findings are template hits — HEX's verifier is the analogue of a badly needed template-quality gate |
| **STRIPS/HTN planners, PDDL** | Symbolic planning | HEX's planner is a small, domain-agnostic regression planner; the security-specific part is typed facts, refutation steering and evidence |

### A naming warning

"HEX" collides with **Hexstrike** — an offensive tool-server framework named in
the same Mandiant/GTIG reporting as ARTEX — and with a number of unrelated
`hex` projects. Nothing in this repo is related to any of them. For a
dissertation or a public artefact, consider always writing it as
"HEX (proof-first pentest kernel)" and keeping the repository description
explicit, so a search for "HEX pentest agent" does not land on a threat report.

---

## Position in one paragraph

HEX deliberately gives up reach — no parallel workers, no shell tools, no
weaponised payloads — in order to measure something ARTEX cannot: whether an autonomous finding can be *proven* from replayable
evidence, whether scope is enforced by the machine rather than the model, and
whether a run is reproducible byte for byte. That trade — a small lab, eleven
actions, no real exploitation, in exchange for a kernel where nothing unproven
enters the world state and every claim re-derives from hashes — is the project's
thesis. ARTEX answers "how far can an agent go?"; HEX asks "how much of what the
agent says can you actually trust, and can you prove it?"

## Sources

* FBI FLASH-20261113-001, *Threat Overview of ARTEX Autonomous Penetration Testing Framework*, 13 Nov 2026.
* Google Threat Intelligence / Mandiant, *ARTEX and Friends: Enter Agentic Offensive Frameworks*, 30 Oct 2026.
* Microsoft Security Blog, *What defenders need to know about ARTEX*, 25 Nov 2026.
* Cloud Security Alliance, *ARTEX and Its Forks: Agentic Pentest Frameworks as Attack Infrastructure*, Nov 2026.
* Project READMEs for community forks (BaaRai/ARTEX, Zeerg/artex, christian-posta/artex), which document the dual-graph architecture, gates and retester.
* Elastic Security Labs and Check Point Research notes on artefact design and the weakened scope mechanism in public builds.
