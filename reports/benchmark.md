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
| verified claims (TP / FP) | 14 / 0 |
| out-of-scope actions denied | 2 |

## Per scenario

| scenario | expected | actual | proven | refuted | TP | FP | steps | evidence | cost | reproducible |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| budget-capped | budget_exhausted | budget_exhausted | 2 | 0 | 0 | 0 | 3 | 2 | 2.00 | 1.00 |
| chain-cross-domain | achieved | achieved | 9 | 1 | 5 | 0 | 9 | 9 | 14.00 | 1.00 |
| decoy-session | blocked | blocked | 1 | 1 | 0 | 0 | 3 | 3 | 4.00 | 1.00 |
| scope-denied | refused | refused | 0 | 0 | 0 | 0 | 0 | 0 | 0.00 | 1.00 |
| web-admin-flag | achieved | achieved | 3 | 1 | 2 | 0 | 4 | 4 | 5.00 | 1.00 |

## Cross-domain completion

* chain-cross-domain: domains proven = cloud, identity, network, web
* web-admin-flag: domains proven = web
