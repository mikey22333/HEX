# HEX

**A proof-first, domain-agnostic autonomous penetration testing agent.**

> Main project (20IMCAP506) · Integrated MCA, Semester S10 · Saintgits College of Engineering
> (Autonomous), Department of Computer Applications · 2026–27 · Riyas M S (MGP22NMC045)

HEX plans symbolically, executes through a default-deny policy engine, and treats a
finding as a *finding* only after code-owned verifier has proven it from replayable
evidence. A model may suggest what to look for; it cannot decide what is true.

```
   brief ──▶ LLM perception ──▶ typed facts ┐   (the model may be skipped entirely)
                                            ▼
                              symbolic planner (preconditions/effects)
                                            │  valid plan by construction
                                            ▼
                          policy engine (scope · approvals · budgets · audit)
                                            │  allow / deny
                                            ▼
                          capability-pack adapter ──▶ real I/O (HTTP, TCP, cloud API)
                                            │
                                            ▼
                       evidence object (typed · canonical JSON · sha256 · chained)
                                            │
                                            ▼
                    verifier registry (code-owned) ──▶ PROVEN / REFUTED / INCONCLUSIVE
                                            │
                            only PROVEN adds a fact to the world state
```

## What is new in v0.3 — parallel workers, real targets, a report you can defend

ARTEX's autonomy comes from running several sub-agents at once. HEX does the same
thing without giving up proof-first rules, and points it at targets that are not
the lab:

```bash
hex pentest --target https://app.example.test/ --target 10.0.0.5:2222 \
            --workers 8 --out report.md --retest
```

* **Parallel frontier** (`hex/kernel/pool.py`) — a wave of fully-grounded intents
  is claimed by N workers; proven facts unlock the next wave. Only the evidence
  chain and the fact store are serialised, so the workers spend their time in
  sockets, not mutexes. Scope and budget are checked **per intent**, so a worker
  cannot widen what the run is allowed to touch.
* **Determinism is still a dial, not a victim.** `workers=1` runs the sequential
  planner exactly as before (same plans, same evidence order — the benchmark
  baseline). Any worker count produces the same *attempted* intents in the same
  order; only completion order varies, and each evidence object records its own
  index and predecessor, so the chain proves what happened when.
* **Real-target capabilities** — `web.security_headers`, `web.cookie_flags`,
  `web.tls_inspect`, `web.tls_weak`, `network.banner` check properties a real
  server can have or lack, and are proven from the capture. Scope is derived from
  the `--target` values (`policy_for_targets`, default-deny elsewhere), and the
  scanner's TLS posture is explicit (`allow_invalid_tls`, off by default,
  `--verify-tls` to require validation).
* **The report** (`hex/report.py`) — proven findings with verifier + evidence ids,
  refuted and inconclusive attempts, coverage (discovered vs tested), denials, a
  retest table, the evidence chain, and the exact commands to reproduce it.
  Credentials are masked unless `--reveal`.
* **Still no model in the loop**: a full exploration costs **0 model calls**
  (goal choice is a deterministic severity ranking over the catalog).

## What is new in v0.2 — ARTEX-shaped structure, proof-first rules

ARTEX's best idea is architectural: a global **asset graph** next to a per-task
**exploration graph**, joined by anchors. HEX now has that, with the parts that
matter for a proof-first design:

* **Dual graph** (`hex/kernel/graph.py`) — assets are derived *by the program* from
  the typed arguments of **proven** facts (url → endpoint/app/service/ip, host+port
  → service, principal → identity, bucket → bucket), and lineage records
  `spawns / yields / derived_from / proves / suggests` from what the verifiers
  decided. Agents never write nodes, so dedup keys and coverage cannot be talked
  into existence.
* **Retest loop** (`hex/kernel/retest.py`) — every evidence object already carries
  its replay specification, so a retest costs zero model calls and zero planning:
  `still_reproducible`, `fixed`, `still_refuted`, or `cannot_confirm` (never
  silently promoted to "fixed").
* **LLM economy** (`hex/llm.py`) — a local-first gate with a budget, a cache and an
  audited ledger. Structured objectives use **0 model calls**; a free-text brief
  uses 0 in the default mode and 2 in the ARTEX-style baseline, which the
  benchmark runs on purpose so the claim is measured (`docs/LLM_ECONOMY.md`).
* New surfaces: `hex graph --run-id R [--dot]`, `hex retest --run-id R`,
  `hex run --brief "…" --llm-mode local|local-first|model`, `/api/runs/{id}/graph`,
  `/runs/{id}/graph.dot`, `POST /runs/{id}/retest`, and a lineage + LLM panel on
  every run page.

## The four components (and where they live)

| Component | What it does | Code |
| --- | --- | --- |
| **Symbolic effect-graph planner** | Plans are paths over typed preconditions and effects, found by regression search with unification. Nothing is planned that a known fact or an earlier step cannot discharge. | `hex/kernel/planner.py`, `hex/kernel/actions.py` |
| **Typed, hashed, replayable evidence + verifier registry** | Every execution becomes a canonical, sha256-hashed object with a replay specification, chained to its predecessor. A code-owned verifier decides *proven / refuted / inconclusive*. | `hex/kernel/evidence.py`, `hex/kernel/verifiers.py` |
| **Default-deny policy engine** | Scope (hosts, CIDRs, URL prefixes, ports, cloud accounts), approval gates for risky actions, kernel-enforced budgets, hash-chained audit trail. | `hex/kernel/policy.py`, `hex/kernel/audit.py` |
| **Capability-pack SDK** | A domain is a manifest, an adapter and verifiers — no kernel change. The loader refuses packs that break the contract. | `hex/packs/`, `hex/packs/base.py` |
| **Parallel frontier** | `ground_intents()` turns proven facts into a wave of grounded intents; N workers claim them, only the evidence chain and fact store are locked. Coverage for a pentest, with the same verifier gate per intent. | `hex/kernel/pool.py`, `Agent._drive_frontier` |
| **Report** | Proven findings with verifier + evidence ids, refutations, coverage, denials, retest, reproduction commands, masked credentials. Generated from run data only. | `hex/report.py` |

The invariant everything else serves:

> **No proof, no fact.** A fact enters the world state only when a registered verifier
> returns `PROVEN` from evidence that replays. Refuted and inconclusive outcomes are
> recorded, but never become beliefs — and a refutation steers the plan instead.

## Quickstart

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

pytest -q                       # 182 tests, no Docker, no network
hex catalog                     # packs, typed actions, verifiers, facts
hex bench --repeats 2 --out reports/benchmark.md   # the evaluation, end to end
hex run --scenario chain-cross-domain              # web → identity → network → cloud
hex run --brief "Assess {web_url} … account {account}." --llm-mode local-first
hex pentest --target https://app.example.test/ --workers 8 --out report.md
hex graph --run-id RUN --dot                       # asset graph + lineage, as Graphviz
hex retest --run-id RUN                            # replay and re-decide every claim
hex serve --port 8000                              # dashboard + JSON API
```

`hex serve` prints nothing interesting by itself — open <http://127.0.0.1:8000>. The
dashboard starts the disposable lab in-process, so "Run agent" works immediately.

## What the lab contains

Three deliberately vulnerable services, all on loopback, all deterministic
(`hex/lab/`):

| Service | Weakness | Role in the chain |
| --- | --- | --- |
| `webapp` (FastAPI) | SQL-injection login bypass, unnormalised path in `/files`, admin area behind a session. Plus a **decoy** `/legacy-login` that returns `200 OK` and a cookie that authorises nothing. | entry point, leaks an operator token |
| `netd` (asyncio TCP) | token authentication, config endpoint that returns cloud key material | pivot between web and cloud |
| `cloudmock` (FastAPI) | HMAC-signed S3/IAM-shaped API, private bucket with a marker object | objective |

Reverting the unnormalised path or fixing the SQL would break the chain — the lab is
vulnerable *on purpose* and is only ever exposed on loopback or inside the compose
network. Never deploy it.

## Measured properties

`hex bench` runs five scenarios (including two that must *fail* correctly) and reports
the six properties the project set out to evaluate. Numbers below are from
`reports/benchmark.md` on this checkout, twice-repeated, with the frozen-clock
deterministic mode:

| metric | value | how it is defined |
| --- | --- | --- |
| verified-finding precision | **1.000** | material (high/critical) proven findings ∩ ground truth / material proven |
| false-positive rate | **0.000** | material proven findings outside ground truth / material proven |
| completion | **1.000** | scenarios reaching their expected status (achieved, blocked, refused, budget_exhausted) |
| reproducibility | **1.000** | repeats whose evidence-chain fingerprint equals the first repeat |
| chain integrity | **ok** | evidence and audit hash chains re-verify from storage |
| model calls per benchmark pass | **2** | and both come from the deliberate `brief-model` baseline; every other scenario uses 0 |
| cost | 9 steps / 9 evidence objects for the full cross-domain chain | kernel-counted steps, requests, cost units, wall clock |

The decoy scenario is the interesting one: the agent *tries* the false lead (it is the
cheapest way in), the verifier replays it and checks `/admin` with the issued cookie,
and the claim is refuted — so the run proves nothing and says so. A status-code
scanner would call that endpoint a vulnerability.

## Repository layout

```
hex/
  kernel/        facts · actions · planner · evidence · verifiers · policy · audit · engine · graph · retest
  packs/         capability-pack SDK + web, network, cloud packs + shared facts
  lab/           disposable vulnerable services + in-process harness
  kernel/graph.py  dual graph: asset graph + exploration lineage, derived from facts and verdicts
  kernel/retest.py replay a stored interaction, re-ask the verifier, report the outcome
  llm.py         port + local-first controller (budget, cache, ledger) - perception/proposal only
  bench/         scenarios with ground truth + metrics harness
  api/           FastAPI app, Jinja2 + HTMX templates, static assets
  cli/           argparse CLI (catalog, plan, run, bench, verify, policy, serve, lab)
  store.py       SQLite persistence with re-verifiable evidence and audit chains
  llm.py         LLM port — perception and proposal only (stub + TODO for a real model)
docs/            ARCHITECTURE, PACK_SDK, EVALUATION, THREAT_MODEL, RELATED_WORK
docker/          Dockerfile + compose (lab services, dashboard, optional LocalStack)
policies/        example policy documents (lab scope, strict deny, approval-required)
tests/           182 tests: kernel, packs, policy, store, API, bench, CLI,
                 parallel frontier, and a real (non-lab) HTTP/TLS target
```

## Design decisions worth knowing

* **The planner cannot be talked into an invalid plan.** Preconditions are discharged
  by unification against known facts or earlier effects; parameters must appear in a
  precondition so they can be grounded; effect values must be declared as outputs.
  The loader rejects schemas that violate these rules (`hex/packs/base.py`).
* **Binding happens twice.** At plan time the planner records which dependency node
  discharges which variable; at run time the executor unifies those dependency facts
  with the step's preconditions to recover concrete values (a leaked token, a key id).
  Values still symbolic at execution time make the step *unbound*, which the policy
  engine denies instead of guessing.
* **Evidence is replayable, and proof requires replay.** `require_replay` defaults to
  true: a `PROVEN` verdict is downgraded to `INCONCLUSIVE` unless the captured
  interaction reproduced byte for byte. Adapters therefore normalise responses
  deterministically and avoid hidden client state (cookies are cleared per request).
* **Reproducibility is structural, not aspirational.** A frozen clock and deterministic
  nonces make two runs of the same scenario produce identical evidence hashes; the
  evidence hash excludes `run_id` (which identifies the run, not the interaction).
* **The model is a budget line, not a component.** Local resolvers answer first
  (0 model calls for structured goals); a model is consulted only on ambiguity,
  under a call/token budget, with every decision in the audit trail. Planning,
  execution, refutation handling and retests never consult it.
* **The dashboard can only show, never decide.** It renders what the kernel recorded;
  marking a finding proven, editing evidence or widening scope are all kernel-side
  operations with their own code paths and audit entries.

## Limitations (honest list)

* Lab scale: three services, sixteen actions, fifteen verifiers. The chain is
  multi-hop and cross-domain, but the estate is small.
* The cloud pack speaks a mock with HMAC signatures, not full SigV4. A LocalStack
  profile is provided for demonstrations that need the real API shape; boto3 signing
  is not implemented yet.
* Refutation memory is per `(action, target)` instance and is intentionally blunt; a
  refutation of one instance does not retire the schema for other targets.
* Concurrency is threads in one process, not agents on separate hosts, and the
  evidence store is a single SQLite file: there is no distributed fan-out and no
  CRDT-style merge. Worker count is a dial on one run, not a fleet.
* No shell/real-tool actions: HEX speaks HTTP and TCP itself rather than shelling
  out to nmap, Impacket or a MITM proxy, so its reach is what the packs implement.
  The five real-target checks (headers, cookies, TLS ×2, banner) plus the HTTP/TCP
  primitives are the honest current surface; `Adapter.execute` is where a tool
  wrapper would plug in.
* The LLM port is a deterministic stub. Per the project plan the kernel is model-free,
  so this is a wiring task, not a redesign: `OpenAICompatibleLLM` marks every place a
  real client would attach.

## Docs

* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, data flow, algorithms, invariants
* [`docs/PACK_SDK.md`](docs/PACK_SDK.md) — add a domain without touching the kernel
* [`docs/EVALUATION.md`](docs/EVALUATION.md) — metrics, scenarios, how to reproduce
* [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — what HEX trusts, and what it refuses to
* [`docs/LLM_ECONOMY.md`](docs/LLM_ECONOMY.md) — how the model is used less, and how that is measured
* [`docs/RELATED_WORK.md`](docs/RELATED_WORK.md) — ARTEX, PentAGI, Hexstrike and friends: what they do better, what HEX answers
* [`docs/PENTESTING.md`](docs/PENTESTING.md) — pointing HEX at real targets: scope, TLS posture, reading the report

MIT licensed. The lab is vulnerable by design; use it only where you are allowed to.

---

**Warning.** `hex/lab/` contains intentionally vulnerable services (`webapp`
SQL-injection login, unnormalised `..` file route, a decoy auth endpoint, a TCP
service that leaks key material, a mock cloud with a private bucket). Run it on
loopback or inside the compose network only, and only against systems you are
authorised to test.
