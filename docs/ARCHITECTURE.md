# Architecture

This document describes what each kernel component guarantees, how data flows
between them, and where each guarantee is enforced in code. It is written for
someone extending HEX (see `PACK_SDK.md`) or reviewing it.

---

## 1. Data flow

```
operator: goal pattern + initial facts
   │
   ├─ preflight: are the objective's targets in scope?            engine.Agent._preflight
   │     no  → status "refused", audited, nothing executed
   │
   ▼
planner.plan(goal, facts)                                          planner.Planner.plan
   │        regression search over typed preconditions/effects
   │        returns a dependency-closed, topologically ordered plan
   ▼
for each step in plan:
   ├─ resolve parameters from previously proven facts             engine.Agent._resolve_bindings
   ├─ policy.check_step(scope, approvals, budgets)                policy.PolicyEngine.check_step
   │      deny → step recorded as denied, plan continues/replans
   ├─ adapter.execute(action, bindings)                           packs.*.Adapter
   │      → typed result: request, response, replay spec, outputs
   ├─ evidence = Evidence(...) with predecessor hash              evidence.Evidence
   ├─ verifiers.verify(evidence, replay context)                  verifiers.VerifierRegistry
   │      PROVEN        → facts added to world state, findings recorded
   │      REFUTED       → finding recorded, nothing added, plan aborted, instance retired
   │      INCONCLUSIVE  → finding recorded, nothing added
   └─ store: evidence, verification, step, findings, audit
   │
   ▼
if goal proven → "achieved" | no plan → "no_plan"/"blocked" | budget → "budget_exhausted"
   → RunResult with findings, evidence chain, audit chain, fingerprint
```

---

## 2. Typed facts

`hex/kernel/facts.py`

A fact is `domain:predicate(arg, arg, ...)` where every argument has a declared
kind (`host`, `url`, `port`, `secret`, `principal`, `account`, `bucket`, `key`,
`path`, `text`). The registry validates arity and each argument on construction,
canonicalises hosts, rejects control characters, and is closed: an unregistered
predicate is an error, not a string that flows onward.

Patterns are facts whose arguments may be variables (`$name`). The planner
searches over patterns; unification (`unify_fact`, `unify_patterns`) is the only
way bindings are created. There are no compound terms, so substitutions are flat
maps with a cycle guard — enough for STRIPS-style planning, and easy to audit.

Two encodings exist deliberately:

* `Fact.render(registry)` — human view, `domain:predicate(argname=value, ...)`;
* `encode_fact(fact)` — canonical JSON stored inside evidence, so verifiers can
  recover arguments without a registry and without ambiguity.

---

## 3. Actions and the pack contract

`hex/kernel/actions.py`, `hex/packs/base.py`

An action declares preconditions, effects, parameters, a verifier id, a risk
level, a cost and the variables the adapter must return (`outputs`, inferred
when not stated). Loading enforces:

1. all patterns are registered and correctly typed;
2. every parameter appears in a precondition (otherwise the planner could never
   ground it from a fact);
3. every effect variable is bound by a parameter, a precondition, or a declared
   output — so a plan can never contain a step whose produced facts are
   undefined;
4. declared outputs are effect variables;
5. the action's pack owns it and its domain is in the pack's manifest;
6. the verifier id exists in the code-owned registry — *no proof, no fact* starts
   here, at load time.

Violations are `PackError`s: a pack is rejected whole rather than partially
loaded.

---

## 4. Planner

`hex/kernel/planner.py`

Regression search with unification:

* `achieve(goal)` succeeds immediately if a known fact unifies with the goal;
* otherwise each action whose effect unifies with the goal is a candidate, and
  its preconditions are discharged recursively;
* the search carries a trail of instance keys to prevent repeating an action
  with the same bindings, and a `achieved` set so one discovery can discharge
  several sibling preconditions without being re-planned;
* candidates are ordered by `(cost, id)`, so search order — and therefore the
  plan — is deterministic;
* depth, step and expansion budgets bound the search; exhaustion is reported as
  `search budget exhausted`, not as "no plan exists";
* an `avoid` set retires refuted instances (action id + known target values).

The result is dependency-closed by construction: a step is appended only after
all the nodes that discharge its preconditions, so creation order is already a
topological order. Each `PlanStep` records `deps`, the effects it will produce,
and the mapping from canonical variables back to declared names.

### Runtime binding

Two different needs:

* **plan time** — which action instances to run, in what order, and which node
  discharges each precondition;
* **run time** — the concrete value of `$secret` for a step whose provider has
  just executed.

`PlanStep.var_names` maps each canonical variable (after substitution) back to
the name the action declared. The executor unifies each dependency step's
declared effects with the facts that step actually produced, producing an
environment; anything still symbolic is an *unbound parameter*, and the policy
engine denies the step. Adapters never invent values: they either receive a
binding or report an output the schema declared.

---

## 5. Evidence

`hex/kernel/evidence.py`

```python
Evidence(
    run_id, seq, step_index, plan_node, pack, domain, action_id, verifier,
    kind,                     # http_exchange | tcp_session | cloud_api_call | pack-defined
    request, response, replay,
    observed_facts,           # canonical JSON encodings of the claimed facts
    captured_at, nonce, predecessor, sha256,
)
```

* **Hashing** is over canonical JSON (sorted keys, no whitespace) of everything
  except the hash itself. `run_id` is excluded: the hash identifies the
  interaction, so two runs of one scenario can be compared. `evidence_id` is
  `sha256(run_id ‖ hash)` — scoped to the run, unique in the store.
* **Chaining**: `predecessor` is the previous evidence hash in the run;
  `verify_chain` reports sequence gaps, broken links and hash mismatches.
* **Replayability**: `replay` is an opaque, pack-interpreted specification
  (method/url/headers/body for HTTP, host/port/payload/terminator for TCP) that
  re-executes the interaction. Adapters normalise responses deterministically
  (selected headers only, body digest plus a bounded excerpt) and clear client
  cookie state per request, so replay is byte-identical.
* **Redaction**: credentials are masked in the UI and API by key hints, never
  before hashing.

---

## 6. Verifier registry

`hex/kernel/verifiers.py`

The registry holds verifiers registered by kernel or pack code, each with a
stable id, a version and the evidence kinds it accepts. `verify()` never raises
and fails closed:

| situation | verdict |
| --- | --- |
| no verifier with that id | INCONCLUSIVE |
| verifier does not accept the evidence kind | INCONCLUSIVE |
| verifier raises | INCONCLUSIVE |
| verification blocked by policy during a replay probe | INCONCLUSIVE |
| verifier says PROVEN but no facts are attached | INCONCLUSIVE |
| verifier says PROVEN but replay did not reproduce the capture (`require_replay`) | INCONCLUSIVE |
| a semantic check failed | REFUTED |
| everything held | PROVEN |

Verifiers may do more than compare bytes. `web.session.proven` replays the login,
then uses the issued cookie against `/admin`; that extra policy-checked request
is what refutes the lab's decoy endpoint. `ReplayContext.probe()` runs every
follow-up through the policy engine, so a verifier cannot widen scope.

---

## 7. Policy engine

`hex/kernel/policy.py`

Policy is a pydantic document (JSON or TOML). Defaults are paranoid: empty scope
means nothing is allowed, `default_effect` is `deny`, and `'*'` is rejected as a
host pattern.

* **Scope** — hosts as exact names, CIDRs or `*.suffix`; URL prefixes; ports;
  cloud accounts; deny lists that win over allow rules; optional
  `deny_public_internet`. Targets come from action parameters by *kind*, so every
  URL, host, port and account an action could touch is checked, not just the
  first.
* **Approvals** — actions whose risk is in `require_for_risk` need a gate:
  `AllowlistGate` (operator pre-approvals, the default), `AutoApproveGate`
  (unattended runs; still audited) or `DenyApprovalsGate`.
* **Budgets** — steps, cost units, requests, wall clock and replans, enforced by
  the kernel (`BudgetTracker`) with a monotonic clock, and failing closed with
  `BudgetExhausted`.
* **Audit** — every decision, execution, verification and pack load is an
  append-only entry whose hash covers the previous entry. `AuditLog.verify()`
  and the store's `integrity()` re-derive the chain.

---

## 8. Engine loop

`hex/kernel/engine.py`

```
preflight → loop:
    plan(goal, facts, avoid)
    execute steps in order:
        bind → policy → budget → execute → evidence → verify → record
        PROVEN  : add facts, record findings, continue
        REFUTED : record, retire instance, abort plan  (the premise is false)
        INCONCLUSIVE / denied / failed : record, continue
    goal met?              → achieved
    no new information?    → blocked
    iteration/budget cap?  → blocked / budget_exhausted
```

Aborting on refutation matters: the rest of the plan was justified by a claim
that has just been disproved, so continuing would stack invalid steps. Replanning
from the proven facts finds the alternative path (in the lab: the injection login
after the decoy is refuted).

`run_open_ended()` is the only place a model is *available*: `perceive(brief)` turns
text into typed targets and `propose_goals()` suggests goal patterns from the
registry. Planning, execution and verdicts stay in the kernel.

`LLMController` (`hex/llm.py`) sits in front of the port and is the reason a run
usually makes **zero** model calls: local resolvers answer first, the model is an
escalation path under a call/token budget, answers are cached and every decision
is written to the audit trail (`llm.local`, `llm.model`, `llm.cache`,
`llm.refused`). `RunResult.llm` carries the ledger. See `docs/LLM_ECONOMY.md`.

---

## 9. Reproducibility

Two runs of the same scenario produce identical evidence hashes when:

* the clock is frozen (`FrozenClock`, used automatically when `deterministic=True`);
* nonces are derived from `(seed, seq)` instead of `secrets.token_hex`;
* the lab is deterministic (fixed tokens, deterministic session derivation, no
  timestamps in bodies);
* adapters avoid hidden state (cookie jars cleared per request).

Then `RunResult.fingerprint = sha256(chain of evidence hashes)` is a like-for-like
comparison, and the benchmark's reproducibility metric is exact rather than fuzzy.
Live runs use `SystemClock` and random nonces, which keeps them honest but makes
fingerprints differ — by design.

---

## 10. Persistence and API

`hex/store.py` keeps runs, plans, steps, evidence, findings, audit entries and
benchmark reports in SQLite. Evidence rows store the hash computed at capture
time; `Store.integrity(run_id)` rebuilds the objects and recomputes — editing a row
breaks the chain, which is what an auditor wants to see demonstrated.

`hex/api/app.py` serves a Jinja2 + HTMX dashboard plus a JSON API. It renders what
the kernel recorded and cannot change verdicts, evidence or scope. Live runs are
started from the dashboard against an in-process lab; a retest button replays a
run's evidence the same way the CLI does.

---

## 11. The two graphs

`hex/kernel/graph.py`

ARTEX's dual-graph model, rebuilt with program-owned derivation:

**Asset graph** — nodes are `root_domain / subdomain / ip / service / app /
endpoint / bucket / identity / account`; parents are computed, never reported.
Assets come from the *typed arguments* of facts, so the mapping is generic: a
`url` argument becomes `endpoint -> app -> service -> ip`, a `host` + `port` pair
in the same fact becomes one `service`, `principal` becomes `identity`, `bucket`
and `account` become themselves. A new pack's facts therefore populate the graph
without the kernel learning the new domain — argument kinds are the contract.

**Exploration graph** — per run: one `goal` node, one `intent` node per executed
step, one `fact` node per finding, a `finding` node for each proven claim and a
`hint` node for each refuted one. Edges are `spawns` (goal → intent),
`yields` (intent → fact/finding), `derived_from` (fact → intent), `proves`
(finding → goal) and `suggests` (refutation hint → replanning). Because the graph
is built from *verdicts*, a `proves` edge exists exactly when the verifier said
PROVEN — the graph cannot claim more than the evidence does.

**Anchors** link lineage nodes to asset keys, which gives coverage: which assets
were touched, by how many evidence nodes, and which never were. `to_dict()` and
`to_dot()` are pure functions of the run, so the CLI, the API, the dashboard and
the tests see the same graph. It is computed after the run finishes and stored
with the run record.

---

## 12. The retest loop

`hex/kernel/retest.py`

A finding is a claim about a moment. `retest_evidence` re-executes the recorded
interaction through the same policy engine (so a retest cannot widen scope) and
asks the same verifier again:

| replay | verifier | outcome |
| --- | --- | --- |
| byte-identical | PROVEN | `still_reproducible` |
| byte-identical | REFUTED, claim was proven | `fixed` |
| byte-identical | REFUTED, claim was refuted | `still_refuted` |
| byte-identical | INCONCLUSIVE | `cannot_confirm` |
| differs / unreachable / denied | — | `cannot_confirm` |

Nothing is ever promoted: an unreachable target is *cannot confirm*, not "fixed".
A retest costs no model calls, no planning and no new scope; it is the replay
machinery that already had to exist for `require_replay`. Outcomes are stored in
the `retests` table, printed by `hex retest` and rendered by `POST
/runs/{id}/retest`.

## 13. Parallel frontier (the ARTEX-shaped worker pool)

`hex/kernel/pool.py`, `Agent.explore`, `Agent._drive_frontier`

The sequential loop is a *planner*: it picks one goal, plans a path to it, and
stops when the goal is proven or refuted. A pentest needs the other shape — cover
the estate, prove what is provable, and say what was not touched. HEX does both,
and the second one is parallel:

```
wave N:  proven facts ──▶ ground_intents() ──▶ [Intent, Intent, Intent …]
                                                    │  ThreadPoolExecutor(workers)
                                                    ▼
         verifier-gated execution per intent ──▶ PROVEN facts ──▶ wave N+1
```

* **Intents, not plans.** An `Intent` is one fully-grounded `(action, bindings)`
  instance whose preconditions already hold (`ground_intents`). The frontier is
  recomputed after every wave from the facts that wave proved, so the pool is
  breadth-first and self-extending: proving a session unlocks traversal, which
  unlocks a token, which unlocks a network login.
* **What is shared.** Only two things: the evidence chain (sequence number +
  predecessor hash) and the fact store. Both are mutated under one `RLock`
  (`_capture_evidence`, fact publication, `AuditLog.record`). Adapter I/O and
  verification run *outside* the lock, which is the whole point: eight workers
  spend their time in `socket`/`httpx`, not queued behind a mutex.
* **What is not shared.** Scope and budget decisions are per intent
  (`check_step` + `consume`) inside each worker, so "worker 3 claimed it" never
  widens what may be touched. A denial is recorded against that intent and the
  wave continues.
* **Determinism.** `workers=1` keeps the sequential planner (identical plans,
  identical evidence order — the benchmark baseline). The frontier with any
  worker count is deterministic in *what it attempts* (intents are sorted by
  `(cost, action_id, bindings)`, deduped by key, `avoid`-filtered) and
  non-deterministic only in *completion order*, which the evidence chain records
  honestly because each object states its own index and predecessor.
* **The model is absent.** `explore()` picks its goal from `local_proposals`
  (deterministic severity ranking over the fact/action catalog). A full
  exploration costs **0 model calls**; the pool makes the model *less* necessary
  because coverage comes from breadth, not from clever goal choice.
* **Stats are part of the result.** `RunResult.workers` carries waves, claimed,
  proven, refuted, denied, throughput, per-worker busy time and the frontier size
  per wave. That is what `hex pentest` reports and what the dashboard's
  "Parallel frontier" card renders.

`web.security_headers`, `web.cookie_flags`, `web.tls_inspect`, `web.tls_weak` and
`network.banner` exist because the frontier needs things to find on estates that
are not the lab: they check properties any real server can have (or lack) and
prove them from the capture, not from a flag the lab planted.

## 14. Real targets, and what that changes

`hex pentest`, `hex/kernel/policy.py::policy_for_targets`, `hex/report.py`

`hex run` drives the disposable lab; `hex pentest` drives whatever you name:

```bash
hex pentest --target https://app.example.test/ --target 10.0.0.5:2222 \
            --workers 8 --out report.md --retest
```

Three things make this more than a rename:

1. **Scope is derived from the command line, not from a template.**
   `policy_for_targets()` turns the exact `--target` values into hosts, URL
   prefixes, ports and accounts, default-deny everywhere else, and stores that
   document with the run. There is no wildcard to widen later.
2. **Scanner TLS semantics are explicit.** A certificate that does not validate
   is a *finding*, so `policy.allow_invalid_tls` (default **off**) lets the scan
   continue and `web.tls_weak` report it; `--verify-tls` turns it back off. The
   report states which mode produced it.
3. **The output is a document you can defend.** `hex/report.py` renders proven
   findings (with verifier id and evidence id), refuted and inconclusive
   attempts, coverage (discovered vs tested assets), the denials, the retest
   table, the evidence chain and the commands to reproduce all of it. Credentials
   are masked unless `--reveal` is passed, because a report gets emailed.
