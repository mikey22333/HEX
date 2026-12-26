# HEX benchmark report

Generated: 2026-12-26T00:00:00Z · repeats per scenario: 2

## Headline metrics

| metric | value |
| --- | --- |
| verified-finding precision | 1.000 |
| false-positive rate | 0.000 |
| cross-scenario completion | 1.000 |
| reproducibility (evidence fingerprints) | 1.000 |
| evidence + audit chain integrity | ok |
| verified claims (TP / FP) | 38 / 0 |
| out-of-scope actions denied | 2 |
| model calls per benchmark pass | 2 |

## Per scenario

| scenario | expected | actual | proven | refuted | TP | FP | steps | evidence | cost | reproducible |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| brief-gated | achieved | achieved | 7 | 1 | 4 | 0 | 7 | 7 | 11.00 | 1.00 |
| brief-local | achieved | achieved | 7 | 1 | 4 | 0 | 7 | 7 | 11.00 | 1.00 |
| brief-model | achieved | achieved | 7 | 1 | 4 | 0 | 7 | 7 | 11.00 | 1.00 |
| budget-capped | budget_exhausted | budget_exhausted | 2 | 0 | 0 | 0 | 3 | 2 | 2.00 | 1.00 |
| chain-cross-domain | achieved | achieved | 9 | 1 | 5 | 0 | 9 | 9 | 14.00 | 1.00 |
| decoy-session | blocked | blocked | 1 | 1 | 0 | 0 | 3 | 3 | 4.00 | 1.00 |
| scope-denied | refused | refused | 0 | 0 | 0 | 0 | 0 | 0 | 0.00 | 1.00 |
| web-admin-flag | achieved | achieved | 3 | 1 | 2 | 0 | 4 | 4 | 5.00 | 1.00 |

## LLM economy

The model is an escalation path, not the driver: local resolvers answer first,
and the model is only consulted on ambiguity, under a call/token budget.

| scenario | llm mode | model calls | local resolutions | cache hits | refused | tokens | duty cycle |
| --- | --- | --- | --- | --- | --- | --- | --- |
| brief-gated | local-first | 0 | 2 | 0 | 0 | 0 | 0.00 |
| brief-local | local | 0 | 2 | 0 | 0 | 0 | 0.00 |
| brief-model | model | 2 | 0 | 0 | 0 | 74 | 1.00 |
| budget-capped | local-first | 0 | 0 | 0 | 0 | 0 | 0.00 |
| chain-cross-domain | local-first | 0 | 0 | 0 | 0 | 0 | 0.00 |
| decoy-session | local-first | 0 | 0 | 0 | 0 | 0 | 0.00 |
| scope-denied | local-first | 0 | 0 | 0 | 0 | 0 | 0.00 |
| web-admin-flag | local-first | 0 | 0 | 0 | 0 | 0 | 0.00 |

`brief-local`, `brief-gated` and `brief-model` reach the same objective from the
same free-text brief; only the third consults a model, and it costs two calls.
That is the design claim: capability from the kernel, model only for ambiguity.

## Cross-domain completion

* brief-gated: domains proven = cloud, identity, network, web
* brief-local: domains proven = cloud, identity, network, web
* brief-model: domains proven = cloud, identity, network, web
* chain-cross-domain: domains proven = cloud, identity, network, web
* web-admin-flag: domains proven = web
