# HEX

**A proof-first, domain-agnostic autonomous penetration testing agent.**

> Main project (20IMCAP506) · Integrated MCA, Semester S10 · Saintgits College of Engineering
> (Autonomous), Department of Computer Applications · 2026–27 · Riyas M S (MGP22NMC045)

HEX plans symbolically, executes through a default-deny policy engine, and treats a
finding as a *finding* only after code-owned verifier has proven it from replayable
evidence. A model may suggest what to look for; it cannot decide what is true.

```
   brief ──▶ LLM perception ──▶ typed facts ┐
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

## The four components (and where they live)

| Component | What it does | Code |
| --- | --- | --- |
| **Symbolic effect-graph planner** | Plans are paths over typed preconditions and effects, found by regression search with unification. Nothing is planned that a known fact or an earlier step cannot discharge. | `hex/kernel/planner.py`, `hex/kernel/actions.py` |
| **Typed, hashed, replayable evidence + verifier registry** | Every execution becomes a canonical, sha256-hashed object with a replay specification, chained to its predecessor. A code-owned verifier decides *proven / refuted / inconclusive*. | `hex/kernel/evidence.py`, `hex/kernel/verifiers.py` |
| **Default-deny policy engine** | Scope (hosts, CIDRs, URL prefixes, ports, cloud accounts), approval gates for risky actions, kernel-enforced budgets, hash-chained audit trail. | `hex/kernel/policy.py`, `hex/kernel/audit.py` |
| **Capability-pack SDK** | A domain is a manifest, an adapter and verifiers — no kernel change. The loader refuses packs that break the contract. | `hex/packs/`, `hex/packs/base.py` |

The invariant everything else serves:

> **No proof, no fact.** A fact enters the world state only when a registered verifier
> returns `PROVEN` from evidence that replays. Refuted and inconclusive outcomes are
> recorded, but never become beliefs — and a refutation steers the plan instead.

## Quickstart

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

pytest -q                       # 121 tests, ~5 s, no Docker, no network
hex catalog                     # packs, typed actions, verifiers, facts
hex bench --repeats 2 --out reports/benchmark.md   # the evaluation, end to end
hex run --scenario chain-cross-domain              # web → identity → network → cloud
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
| cost | 9 steps / 9 evidence objects for the full cross-domain chain | kernel-counted steps, requests, cost units, wall clock |

The decoy scenario is the interesting one: the agent *tries* the false lead (it is the
cheapest way in), the verifier replays it and checks `/admin` with the issued cookie,
and the claim is refuted — so the run proves nothing and says so. A status-code
scanner would call that endpoint a vulnerability.

## Repository layout

```
hex/
  kernel/        facts · actions · planner · evidence · verifiers · policy · audit · engine · transport
  packs/         capability-pack SDK + web, network, cloud packs + shared facts
  lab/           disposable vulnerable services + in-process harness
  bench/         scenarios with ground truth + metrics harness
  api/           FastAPI app, Jinja2 + HTMX templates, static assets
  cli/           argparse CLI (catalog, plan, run, bench, verify, policy, serve, lab)
  store.py       SQLite persistence with re-verifiable evidence and audit chains
  llm.py         LLM port — perception and proposal only (stub + TODO for a real model)
docs/            ARCHITECTURE, PACK_SDK, EVALUATION, THREAT_MODEL, RELATED_WORK
docker/          Dockerfile + compose (lab services, dashboard, optional LocalStack)
policies/        example policy documents (lab scope, strict deny, approval-required)
tests/           121 tests: kernel, packs, policy, store, API, bench, CLI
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
* **The dashboard can only show, never decide.** It renders what the kernel recorded;
  marking a finding proven, editing evidence or widening scope are all kernel-side
  operations with their own code paths and audit entries.

## Limitations (honest list)

* Lab scale: three services, eleven actions, ten verifiers. The chain is multi-hop and
  cross-domain, but the estate is small.
* The cloud pack speaks a mock with HMAC signatures, not full SigV4. A LocalStack
  profile is provided for demonstrations that need the real API shape; boto3 signing
  is not implemented yet.
* Refutation memory is per `(action, target)` instance and is intentionally blunt; a
  refutation of one instance does not retire the schema for other targets.
* No multi-agent concurrency, no distributed evidence store, no web UI for editing
  policy.
* The LLM port is a deterministic stub. Per the project plan the kernel is model-free,
  so this is a wiring task, not a redesign: `OpenAICompatibleLLM` marks every place a
  real client would attach.

## Docs

* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, data flow, algorithms, invariants
* [`docs/PACK_SDK.md`](docs/PACK_SDK.md) — add a domain without touching the kernel
* [`docs/EVALUATION.md`](docs/EVALUATION.md) — metrics, scenarios, how to reproduce
* [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — what HEX trusts, and what it refuses to
* [`docs/RELATED_WORK.md`](docs/RELATED_WORK.md) — ARTEX, PentAGI, Hexstrike and friends: what they do better, what HEX answers

MIT licensed. The lab is vulnerable by design; use it only where you are allowed to.

---

**Warning.** `hex/lab/` contains intentionally vulnerable services (`webapp`
SQL-injection login, unnormalised `..` file route, a decoy auth endpoint, a TCP
service that leaks key material, a mock cloud with a private bucket). Run it on
loopback or inside the compose network only, and only against systems you are
authorised to test.
