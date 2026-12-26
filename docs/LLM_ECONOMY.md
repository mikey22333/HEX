# LLM economy: why HEX asks a model far less often than an LLM-first agent

ARTEX and its neighbours are *LLM-first*: the planner is a model call, so a task
makes at least one model call per planning round, per intent, per wake-up. Its own
documentation notes a task cannot even start a worker below roughly 50,000 tokens.
That is the design centre of that system, and it buys real capability — the model
can improvise against an estate nobody enumerated in advance.

HEX takes the opposite bet. The model is an **escalation path**, not the driver:

1. a **deterministic resolver** answers the request if it can (typically: always);
2. otherwise the request goes to a **budgeted, audited, cached** model call;
3. and whatever comes back is only ever *facts* or *goal candidates* — never a
   plan, never an execution, never a verdict.

This document explains the mechanics, the measurement, and the honest limits.

---

## The port, in one screen

```python
class LLMPort(Protocol):
    def describe(self) -> dict: ...
    def perceive(self, brief, *, registry) -> Sequence[Fact]: ...
    def propose_goals(self, *, observed, library, registry, limit=3) -> Sequence[Proposal]: ...
```

Two operations, both narrow. `perceive` maps free text to *typed* facts that are
validated by the fact registry (so a model cannot invent a predicate or a target
kind). `propose_goals` maps the current world state to registered goal patterns.
There is deliberately no `plan()`, no `decide()`, no `execute()`.

Around that port sits `LLMController` (`hex/llm.py`), which owns the economics:

| mode | behaviour | measured model calls (benchmark) |
| --- | --- | --- |
| `local` | never calls the port; resolvers only | 0 |
| `local-first` (default) | resolvers first, model on ambiguity | 0 |
| `model` | the ARTEX-style baseline: every decision is a model call | 2 |

`hex run --llm-mode {local,local-first,model}` selects it; benchmark scenarios
declare it so the comparison is executed, not asserted.

---

## What the local resolvers actually do

They are small, deterministic and inspectable — the point is that a security
engineer can predict them, which is not true of a sampled model.

**Perception** (`local_perceive`):

* every `http(s)://…` URL becomes a `web:target` fact (except a URL explicitly
  introduced as a *cloud endpoint*, which becomes `cloud:endpoint(url, account)`);
* `host:port` pairs become `network:target` facts — and host:port pairs *inside*
  a URL are stripped first, so `http://127.0.0.1:8080/` does not also become a
  phantom `network:target(127.0.0.1, 8080)`;
* `account …` / `account=…` supplies the cloud account;
* everything is funnelled through `registry.make/validate`, so a malformed
  target is an error rather than a fact.

**Proposal** (`local_proposals`) ranks the registry's impact-bearing fact types
(`critical` → `high` → `medium`), keeps only those some action can actually
produce, and returns the top *n*. It is structural, not clever — and for the
briefs in the benchmark it picks exactly the goal the operator wanted.

That is why three different modes reach the same objective: **the capability was
never in the model**. It is in the pack schemas, the planner and the verifiers.

---

## When does a model actually get called?

In `local-first` mode, only when a resolver cannot answer:

* the brief names no parseable target (`"something feels off about the shop front"`);
* the registry offers no producible goal (a pack surface with no impact facts);
* a resolver raises (treated as "no answer", logged, not retried in a loop).

Everything else — including replanning after a refutation, budget exhaustion,
evidence replay and retesting — never touches the port. Refutation memory,
`require_replay` and the retest loop are all kernel logic.

## Enforcement, not etiquette

* **Budget.** `LLMBudget(max_model_calls, max_tokens, allow_model)`. When it is
  spent, the request is *refused* and the local answer is used: `llm.refused`
  is written to the audit log with `decision="deny"`. An agent cannot spend its
  way out of the budget.
* **Cache.** Answers are keyed by `sha256(op, payload)`, so repeated questions in
  one run (or across scenarios in a benchmark) cost nothing: `cache_hits` is a
  first-class counter.
* **Audit.** Every decision lands in the hash-chained audit trail: `llm.local`,
  `llm.model`, `llm.cache`, `llm.refused`. A run's model usage is part of the run
  record (`result.llm`), so "how much did this cost?" is answerable per run and
  per benchmark pass.
* **Tokens.** Estimated as characters / 4 and reported; when a real client is
  wired in, replace the estimate with the vendor's usage numbers.

## Measurement

`hex bench` prints an **LLM economy** table. On this checkout, two repeats each:

| scenario | mode | model calls | local resolutions | tokens |
| --- | --- | --- | --- | --- |
| brief-local | local | 0 | 2 | 0 |
| brief-gated | local-first | 0 | 2 | 0 |
| brief-model | model | 2 | 0 | 74 |
| every structured scenario | local-first | 0 | 0 | 0 |

The three `brief-*` scenarios start from the *same free text* and reach the *same
objective* with the *same proofs*; only the third consults a model. So the
frugality claim is a measured property of the system, not a preference.

For context, an LLM-first agent of ARTEX's shape makes at least one model call per
planning round and typically several per intent; the difference is not 20%, it is
"zero for structured goals, two for a free-text brief, and the model is never in
the execution loop at all".

---

## What this costs

Being honest about the trade:

* **Less improvisation.** The resolver parses briefs shaped like the ones we
  tested. Ask for something bizarre — "look at whatever the supplier portal talks
  to" — and `local-first` escalates, which is exactly when you pay a model call.
* **Smaller estates.** A symbolic planner needs declared action schemas. Packs
  pin the vocabulary, so an estate whose surfaces nobody modelled will produce
  "no plan", not a heroic exploit chain.
* **The benchmark's LLM numbers are a floor, not a ceiling.** With `StubLLM`, a
  "model call" costs nothing and answers deterministically; with a real provider
  the same two calls cost money and may be wrong. What the harness proves is the
  *count*, which is the part that dominates cost at scale.

## Wiring a real client

`OpenAICompatibleLLM` marks the two call sites. When implementing them:

1. ask for JSON, validate every fact with `registry.validate` and every goal with
   `registry.parse_pattern`; drop anything that does not fit — never coerce;
2. keep `local-first` as the default mode and let the budget stay small;
3. do not add a `plan()` method. If a model ever needs to choose steps, the
   correct change is a new *pack*, not a new capability on the port.


## v0.3: parallelism replaces goal-guessing

The frontier makes the model even less necessary, and this is measured, not
argued:

* `hex pentest` (any `--workers`) runs `explore()`, whose goal is chosen by
  `local_proposals()` — a deterministic severity ranking over the catalog — and
  whose coverage comes from breadth-first grounding. `result.llm["model_calls"]`
  is **0** on every run in `tests/test_parallel.py` and
  `tests/test_real_targets.py`.
* The parallelism is in the workers, not in the reasoning: N workers claim
  intents, and the "what should I try next" question is answered by the fact store
  (what is provable now), not by a prompt.
* What the model is still for: turning an ambiguous free-text brief into typed
  facts and a ranked shortlist of goals (`--brief`, `--llm-mode model`), which the
  benchmark prices at 2 calls per pass — the same budget as v0.2, now amortised
  over a much larger number of executed intents.
