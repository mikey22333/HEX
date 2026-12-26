# Capability-pack SDK: adding a domain without touching the kernel

A capability pack is a manifest, a set of typed actions, the verifiers those
actions name, and an adapter that can execute and replay them. The kernel learns
everything it needs from the pack; there is no registry of "supported domains"
anywhere in `hex/kernel/`.

The rule that shapes the API: **an action's effect is only trusted if a
code-owned verifier proves it.** The loader enforces that at load time
(`hex/packs/base.py::PackRegistry.load`), so a pack cannot ship an action that
produces unverified facts.

---

## 1. Facts

Decide the typed vocabulary first. Every predicate and argument kind is declared
once:

```python
from hex.kernel.facts import ArgSpec, FactType

FACT_TYPES = (
    FactType("notes", "target", (ArgSpec("name", "text"),), severity="info"),
    FactType("notes", "note_read",
             (ArgSpec("name", "text"), ArgSpec("body_digest", "text")),
             doc="the note body was returned by the service", severity="medium"),
)
```

Kinds available today: `host`, `url`, `port`, `secret`, `principal`, `account`,
`bucket`, `key`, `path`, `text`.

Kinds are not decoration: the asset graph is derived from them. A `url` argument
becomes `endpoint -> app -> service -> ip`; a `host` plus a `port` in the same fact
becomes one `service`; `principal` becomes an identity node; `bucket` and `account`
become themselves. Declare the narrowest kind that fits and your domain shows up in
the lineage and coverage views without a line of kernel code. Facts are validated and canonicalised on
construction; unknown predicates are errors. `severity` is what the benchmark
uses to decide whether a proven fact is a *material* finding (`high`/`critical`)
or context (`info`/`low`/`medium`).

Shared, cross-domain facts live in `hex/packs/common.py`
(`identity:credential`, `cloud:access_key`). That is how the web pack can leak a
credential that the network pack spends and the cloud pack trades for an object.

---

## 2. Actions

```python
from hex.kernel.actions import Action, Risk
from hex.kernel.facts import FactPattern

ACTIONS = (
    Action(
        id="notes.read",
        domain="notes",
        pack="notes",
        summary="read a note by name",
        preconditions=(FactPattern("notes", "target", ("$name",)),),
        effects=(FactPattern("notes", "note_read", ("$name", "$body_digest")),),
        params=(ArgSpec("name", "text"),),
        verifier="notes.read.proven",
        risk=Risk.LOW,
        cost=1.0,
        outputs=("body_digest",),   # optional: inferred from unbound effect vars
    ),
)
```

Rules the loader checks:

| rule | why |
| --- | --- |
| patterns registered and typed | no untyped strings in the world state |
| every parameter appears in a precondition | otherwise the planner can never ground it |
| every effect variable is bound by a param, precondition or declared output | no step with undefined outputs |
| declared outputs are effect variables | the adapter contract is checkable |
| `action.pack` is your pack id, `action.domain` is in your manifest | ownership |
| `action.verifier` is registered after your `register_verifiers` runs | no proof, no fact |

Cost and risk matter beyond bookkeeping: the planner prefers cheaper actions
(so cheaper-but-unknown paths get tried first and refuted), and risk drives the
approval gate.

---

## 3. Verifiers

A verifier receives the evidence and a replay context, performs checks, and
returns a verdict. Use `replay_check` and `decide` to keep the fail-closed
semantics consistent:

```python
from hex.kernel.verifiers import Check, ReplayContext, Verification, decide, observed_args, replay_check

def register_verifiers(registry):
    @registry.register("notes.read.proven", version="1", kinds=["notes_call"])
    def _read(evidence, ctx: ReplayContext) -> Verification:
        args = observed_args(evidence, "notes:note_read") or ["", ""]
        replayed = replay_check(ctx)                       # re-executes the capture
        checks = [
            replayed,
            Check("body_present", bool(evidence.response.get("body_len"))),
            Check("digest_matches", evidence.response.get("body_digest") == args[1]),
        ]
        return decide(
            checks,
            verifier_id="notes.read.proven",
            verifier_version="1",
            evidence=evidence,
            success="the note body was returned and reproduced",
            refuted="the service did not return the note",
            replayed=ctx.replay_match,
        )
```

`decide()` maps: all semantic checks pass + replay matches → `PROVEN`; a semantic
check fails → `REFUTED`; semantics fine but replay differs → `INCONCLUSIVE`.

Verifiers may probe further (`ctx.probe(spec)`) when one interaction is not
enough — for example checking that a session cookie actually authorises an admin
page. Probes are policy-checked like every other request, so a verifier cannot
escape scope, and they are recorded in the replay context.

---

## 4. Adapter

The adapter is the only part that performs I/O. It returns a typed result and
must be able to re-execute a recorded interaction:

```python
from hex.packs.base import ActionResult

class NotesAdapter:
    pack_id = "notes"

    def __init__(self, ctx):
        self.http = ctx.http          # policy-aware client: budgets + scope

    def execute(self, action_id, bindings) -> ActionResult:
        url = bindings["url"] + "/notes/" + bindings["name"]
        resp = self.http.request("GET", url, agent_action="notes.read")
        request = {"kind": "http", "method": "GET", "url": url, "headers": {}, "body": ""}
        response = normalise_http(status=resp.status_code,
                                  headers=resp.headers.multi_items(), body=resp.text)
        return ActionResult(
            kind="notes_call",
            request=request,
            response=response,
            replay={"kind": "http", "targets": [{"kind": "url", "value": url}],
                    "method": "GET", "url": url, "headers": {}, "body": ""},
            outputs={"body_digest": sha256(resp.text.encode()).hexdigest()},
        )

    def replay(self, spec):
        # must reproduce the same normalised request/response for the same spec
        ...
```

Guidance that comes from hard experience in this repo:

* **Be deterministic.** No timestamps, random ids or ordering surprises in what
  you normalise, or replay will not match and nothing will ever be proven.
* **No hidden state.** `HttpClient` clears its cookie jar before every request;
  if you need a session, carry the cookie explicitly in the request you record.
* **Prefer self-delimiting protocols.** The lab's TCP service ends every response
  with `END`, so a client never has to guess how much to read and the captured
  bytes are identical on replay.
* **Only return declared outputs.** The kernel rejects adapter outputs for
  variables the action did not declare.
* **Raise `ExecutionError` for transport failure.** A step that cannot run should
  not fabricate an empty result.

---

## 5. The pack

```python
from hex.packs.base import CapabilityPack, PackContext

class NotesPack(CapabilityPack):
    id = "notes"
    name = "Notes service testing"
    version = "0.1.0"
    domains = ("notes",)
    description = "read notes from a lab notes service"

    def fact_types(self): return FACT_TYPES
    def actions(self): return ACTIONS
    def register_verifiers(self, registry): register_verifiers(registry)
    def make_adapter(self, ctx): return NotesAdapter(ctx)
```

Register it in `hex/packs/__init__.py::builtin_packs()` — or load it from a path
at run time, which needs no repo change at all:

```python
from hex.packs import load_pack_from_path
pack = load_pack_from_path("~/my_packs/notes.py")   # module exposing register()
```

`hex catalog` and `/catalog` pick it up automatically: facts, actions and
verifiers are discovered from the manifest.

---

## 6. Checklist

- [ ] fact types registered for everything you emit, with sensible severities
- [ ] every parameter appears in a precondition of its action
- [ ] every effect variable is a param, a precondition variable, or a declared output
- [ ] a verifier per action, registered in `register_verifiers`
- [ ] adapter normalises deterministically and `replay()` reproduces `execute()`
- [ ] replay spec carries `targets` so replay is policy-checked
- [ ] tests: `execute` succeeds, `replay` matches, a wrong claim is `REFUTED`,
      an unreachable service yields `INCONCLUSIVE`
- [ ] a scenario in `hex/bench/scenarios.py` if the domain is part of the evaluation
