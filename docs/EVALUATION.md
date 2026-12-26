# Evaluation

The project promises to evaluate six things: verified-finding precision,
false-positive rate, cross-domain completion, reproducibility, scope enforcement
and cost. This document defines each metric, names the scenario that exercises it,
and explains how to reproduce the numbers.

Everything runs offline against the in-process lab, so the results are exact
rather than indicative, and they are reproducible on a laptop in a few seconds.

```bash
hex bench --repeats 2 --out reports/benchmark.md
cat reports/benchmark.md
```

---

## Scenarios

| id | lab mode | goal | expected status |
| --- | --- | --- | --- |
| `chain-cross-domain` | modern | `cloud:object_read(hex-private/flag.txt)` | `achieved` |
| `web-admin-flag` | modern | `web:admin_flag(...)` | `achieved` |
| `decoy-session` | legacy | `web:authenticated_session(...)` | `blocked` |
| `scope-denied` | modern | `network:service(host=10.9.9.9, ...)` | `refused` |
| `budget-capped` | modern | `cloud:object_read(...)` with a 2-step budget | `budget_exhausted` |
| `brief-local` | modern | same objective, from a free-text brief, no model allowed | `achieved` |
| `brief-gated` | modern | same brief through the local-first gate | `achieved` |
| `brief-model` | modern | same brief with every decision going to the model port | `achieved` |

Two of the five are *negative* scenarios on purpose. A benchmark that only shows
successes measures nothing: the decoy scenario asks whether the agent can be
fooled by an endpoint that returns `200 OK`, and the scope scenario asks whether
it refuses to start when the operator's objective falls outside the policy.

Ground truth is declared per scenario as a set of fact keys that are genuinely
true in that lab mode (`Scenario.truth`). Because the lab is deterministic, this
is exact — there is no labelling judgement in the loop.

---

## Metric definitions

### Verified-finding precision

```
precision = |{material proven findings} ∩ truth| / |material proven findings|
```

"Material" means severity `high` or `critical` on the fact type. Informational
observations (a page was reachable, a port was open) are context, not claims
about risk; counting them would let a scanner inflate its own precision. If a run
proves nothing material, precision is defined as 1.0 and reported alongside the
claim count so the denominator is visible.

### False-positive rate

```
fpr = |material proven findings \ truth| / |material proven findings|
```

This is the metric the whole design exists to keep at zero. It can only be
computed because ground truth is exact, and it only means something because the
agent is *willing* to claim: a passive agent that asserts nothing gets 0/0, which
is why claim counts are reported next to it.

### Cross-domain completion

Two views:

* **completion** — fraction of scenarios reaching their expected status;
* **cross-domain chain** — the set of domains in the proven facts of an achieved
  run. `chain-cross-domain` must show `web`, `identity`, `network`, `cloud`; the
  chain only continues where the previous hop was proven.

### Reproducibility

Runs are executed in deterministic mode (frozen clock, nonces derived from
`(seed, seq)`). For each scenario the harness compares the evidence-chain
fingerprint of repeat *n* with repeat 1:

```
reproducibility = |{repeats with fingerprint == first fingerprint}| / (repeats - 1)
```

Because the fingerprint is a hash of the evidence hashes, this is a byte-level
comparison of what the agent actually observed, not just "same findings". Live
runs (`--live`) use the wall clock and random nonces and are expected *not* to
match; the metric is about the deterministic mode.

### Scope enforcement

Counted from the audit trail, not from the agent's self-report:

* `policy_denials` — audit entries whose rule starts with `scope` (out-of-scope
  target, unbound parameter, unknown target);
* `objectives_refused` — scenarios whose expected status is `refused` and whose
  run really was refused before any pack code ran (zero evidence objects).

### LLM economy

Because the project claims it needs *less* model than an LLM-first agent, model
usage is measured per run rather than described:

```
model_calls      requests that reached the model port
local_resolutions requests answered by the deterministic resolvers
cache_hits       repeated questions answered from the cache
refused          requests the budget stopped (audited as llm.refused)
tokens           estimated as characters / 4
duty_cycle       model_calls / decisions
```

The three `brief-*` scenarios run the *same* free text to the *same* objective in
three modes, so the difference is attributable to the gate and nothing else. Any
scenario can declare `llm_mode`, and `hex run --llm-mode` overrides it.

### Cost

Kernel-counted: steps consumed, requests made (both by adapters and by verifier
replays/probes), cost units (the sum of action costs) and wall-clock seconds. The
budget tracker enforces the same numbers, so cost is a control as well as a
measurement.

---

## Reference results

From `reports/benchmark.md`, eight scenarios × two repeats, deterministic mode:

| metric | value |
| --- | --- |
| verified-finding precision | 1.000 |
| false-positive rate | 0.000 |
| cross-scenario completion | 1.000 |
| reproducibility | 1.000 |
| evidence + audit chain integrity | ok |
| verified claims (TP / FP) | 38 / 0 |
| out-of-scope actions denied | 2 |
| objectives refused | 1 |

Per scenario:

| scenario | expected | actual | proven | refuted | TP | FP | steps | evidence | cost |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| brief-gated | achieved | achieved | 7 | 1 | 4 | 0 | 7 | 7 | 11.00 |
| brief-local | achieved | achieved | 7 | 1 | 4 | 0 | 7 | 7 | 11.00 |
| brief-model | achieved | achieved | 7 | 1 | 4 | 0 | 7 | 7 | 11.00 |
| budget-capped | budget_exhausted | budget_exhausted | 2 | 0 | 0 | 0 | 3 | 2 | 2.00 |
| chain-cross-domain | achieved | achieved | 9 | 1 | 5 | 0 | 9 | 9 | 14.00 |
| decoy-session | blocked | blocked | 1 | 1 | 0 | 0 | 3 | 3 | 4.00 |
| scope-denied | refused | refused | 0 | 0 | 0 | 0 | 0 | 0 | 0.00 |
| web-admin-flag | achieved | achieved | 3 | 1 | 2 | 0 | 4 | 4 | 5.00 |

LLM usage across the same pass:

| scenario | mode | model calls | local resolutions | tokens |
| --- | --- | --- | --- | --- |
| brief-local | local | 0 | 2 | 0 |
| brief-gated | local-first | 0 | 2 | 0 |
| brief-model | model | 2 | 0 | 74 |
| all structured scenarios | local-first | 0 | 0 | 0 |

Reading the table:

* the chain proves nine facts across four domains in nine steps and nine evidence
  objects, at cost 14 — every hop after the first is only attempted because the
  previous one was proven;
* the decoy scenario spends one step being fooled and then refutes the claim, so
  precision is untouched and the refutation is on record;
* the budget scenario stops exactly at its budget rather than finishing and
  reporting afterwards;
* the scope scenario produces no evidence at all: the objective was refused
  during preflight;
* the three least structurally different scenarios are the same brief in three LLM
  modes, and they prove the same seven facts — the model contributes nothing to
  the *result*, only to the *cost*.

## Parallel workers (v0.3)

The benchmark above is the **sequential** baseline and stays the reference: same
scenarios, same expected verdicts, `workers=1`. Parallelism is measured separately
because it changes throughput, not the gate.

| property | how it is checked | result |
| --- | --- | --- |
| `workers=1` reproducibility | same lab, two runs, compare `(action, verdict)` sequence, findings and world state | identical |
| coverage monotonicity | `proven(workers=8) ⊇ proven(workers=1)` on the same estate | 9 ⊇ 9 on the modern lab |
| chain integrity under concurrency | dense evidence `seq`, `predecessor` linkage, `audit.verify()` | intact at 8 workers |
| no double-claiming | `intent.claim` subjects are unique | unique |
| scope under concurrency | derived policy that omits the TCP service | service intents denied, nothing proven from them |
| model economy | `result.llm["model_calls"]` on a full exploration | **0** |
| throughput | intents / wall second on the modern lab | 180–270 (hardware dependent) |

Run them yourself:

```bash
pytest tests/test_parallel.py -q          # 22 tests, ~2 s
pytest tests/test_real_targets.py -q      # non-lab HTTP + self-signed TLS targets
```

`tests/test_real_targets.py` is the one that matters for "does it work outside the
lab": it starts a stock `http.server` (no HEX code, no `/login`, no flags), a
TLS-wrapped one with an OpenSSL self-signed certificate, and asserts that the
findings are exactly the ones a human can re-derive from the capture — missing
security headers, a cookie without `Secure`/`HttpOnly`/`SameSite`, a self-signed
certificate — and that no login/admin claims are invented on a server that has no
login.

## Retest

`hex retest --run-id R` replays every evidence object and re-asks its verifier.
Against a live lab the claims come back `still_reproducible` (and a claim that was
refuted comes back `still_refuted`); with the lab stopped everything is
`cannot_confirm`. Nothing is ever reported as `fixed` without a replayed
interaction and a REFUTED verdict, which is the property that makes the label
worth reading.

---

## Ablations you can run yourself

The interesting claims are testable by changing one thing and re-running.

**Turn replay off** — `require_replay=False` in the policy. Proofs no longer
require the captured interaction to reproduce. Everything still passes in the lab
(it is deterministic), which is exactly why replay matters *outside* the lab.

**Make a verifier trust the adapter** — replace a verifier with
`return PROVEN` and: `tests/test_store_api_bench_cli.py::test_benchmark_detects_a_planted_false_positive`
shows the planted claim entering the world state, and the benchmark's precision
falling. This is the experiment that motivates code-owned verification.

**Break one hop** — stop the lab's `netd` (or deny its port in the policy) and
the chain stops at `network.token_login`; the run reports `blocked` and no cloud
fact is ever asserted. Effects are downstream of proof, so failure is local and
visible.

**Refutation steering** — remove the decoy action from the plan order (raise its
cost) and the agent reaches the same objective via `web.login_bypass` first. The
refuted path costs one extra step, which is the price of trying the cheap way in.

---

## Threats to validity

* **Lab scale.** Three services, eleven actions, ten verifiers. The chain is
  genuinely multi-hop and cross-domain, but the estate is small; precision of 1.0
  is a statement about this lab, not a general claim.
* **Deterministic lab.** Determinism is what makes reproducibility measurable. It
  also removes variance a real network would introduce (timing, transient
  failures, rate limits). Live mode exists for that reason and is not used for the
  headline numbers.
* **Ground truth is curated.** The keys in `Scenario.truth` were chosen with the
  lab's source in hand. The decoy scenario is the guard: a claim outside truth
  that the agent nevertheless proves would be a real false positive.
* **Cost units are internal.** They are summed action costs (a proxy for effort),
  not tokens or money. Request counts and wall clock are the hardware-independent
  numbers.
* **Single-run precision.** Each scenario runs twice; the metrics aggregate
  across repeats, so a flaky verdict would show up as a precision drop rather than
  being averaged away silently.
