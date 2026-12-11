# Methodology

## Loop

```
STEP1: ingest → product+matrix → intel → map → hunt+graph+taint → queue
STEP2: critic → host-tool prove → critic-on-evidence → replay → report
```

Do not run readiness theater or fake 95% claims before observations exist. See `references/two-step.md`.

## Phases

1. `ingest` — raw + parse receipt
2. `product` — actors, joints, then `MATRIX.md`
3. `intel` — disclosed bugs, old routes, changelog (mandatory once)
4. `map` — in-scope surface + JS/schema extract (`js-extract.py`) + authenticated HAR/XHR harvest (`harvest_surface.py`) so instance routes exist, not only collection roots. `endpoint-probe.py` only on discovered API prefixes, not as a class sweep.
5. `hunt` — hypothesis cards, taint, EV, coverage rows. Joint-triggered helpers only: `jwt-probe.py` / `protocol-probe.py` / `race-probe.py` / `auth-lifecycle.py` when PRODUCT/harvest shows a matching joint (JWT, XML/CORS/redirect, coupon/single-use, OAuth refresh). Never a mandatory probe catalog.
6. `queue` — promote only cards that pass `references/queue.md`
7. `critique` — refute pass (Step 2) with fallback-before-kill verification
8. `prove` — this host’s tools send the planned SAFE request, or the operator pastes wire evidence
9. `report` — confirmed only, title-capped by `references/proof-levels.md`

## What “test” means

Plan the request shape, actors, and falsification check, then use this terminal host’s tools.
Do not fabricate the response. Tool output or an operator paste goes to `JOURNAL.md`, then Critic.

## Class order is not the hunt

Do not walk XSS → SQLi → SSRF as a scanner. Bind classes to product joints from `PRODUCT.md`. Access control and business logic come first when two actors exist. Reflection classes come first only when EV says so (for example a high-bounty unauth reflected sink already grounded in JS).

## Chains

A chain is allowed as a hypothesis (`open redirect + token in fragment + weak redirect allowlist`).
Each hop needs its own card.
A chain is `CONFIRMED` only if every hop SURVIVES critique and evidence exists for the dataflow, not because a recipe name exists.

## Intensify (hunter default)

A leak is fuel, not a stopping point. After any extra field, object id, token shard, or unexpected 200:

1. Write the value class into `PRODUCT.md` / `TAINT.md` (not a dump of real PII).
2. Ask what joint it unlocks — other-user object, admin path, export, reset, webhook, location, price:
   - **Resource Readback & Execution**: Whenever a resource is created or saved (e.g. `POST /api/v2/saved-searches` -> `search_id`, `POST /api/v2/support/tickets` -> `ticket_id`), immediately queue the corresponding trigger/execution route (`GET /saved-searches/{id}/run`, `GET /admin/review/tickets/{id}`). Never leave a creation unexecuted!
   - **Leaked Job / File IDs**: If an activity feed or notification leaks a `job_id`, `file_id`, or `invoice_id`, immediately queue download/fetch tests on related export routes (`/export/jobs/{id}/download`, `/files/download?name=`).
   - **Workflow State Skipping**: On order/document state machines, always test skipping intermediate steps (e.g. transitioning directly to `shipped` or `completed` without payment or approval).
   - **Negative & Boundary Values**: On pricing, quote, and quantity endpoints (e.g. `/checkout/quote`), test negative values (`quantity: -1`) and zero to identify reverse credit or balance manipulation flaws.
3. Put that hop on `GRAPH.md` and keep the first card alive as a primitive.
4. That hop is the **one** next action (`scripts/next_action.py`) unless it is out-of-scope. Do not replace it with jwt/protocol/race tourism.

Do not close “information disclosure” and walk to a random XSS class.

## Sibling hop

After a grounded hit on a path prefix or object family, the same turn lists siblings: other methods on that path (`GET` then `PUT`/`PATCH`/`DELETE`) and neighbor resources under the same prefix (`/orders` → `/invoices`). If nine routes in a module check auth, the tenth is the question. Not a class cookbook.

Finding-triggered: a grounded IDOR/BOLA card on a prefix queues BFLA / export / delete on that same prefix the same turn. Do not walk to a random XSS class.

## Naming anomaly

`userId` next to `user_id` / `uid` on related routes is a GRAPH edge — likely another team, weaker check. Own `COVERAGE` row.

## Auth-aware remap

Anonymous crawl is not `deep` for IDOR/BOLA. After `AUTH.md` has a live session, remake JS/HAR/sitemap for that host. New routes from the logged-in client go on `ASSETS.md` the same turn.

## Packet-first sign

If Repeater/`curl` fails with invalid signature / bot:

1. Replay the captured request unchanged.
2. Replay again after a few minutes (freshness).
3. Change one body field, keep `sign`/`sig`.

If (1) works, the captured packet is replayable — that is not proof the request is unsigned. If (3) still works, that field is outside the MAC — IDOR fuel. Reversing the algorithm is never a finding.

## Incomplete patch

If the operator says a card was fixed, do not close the family. Open a new sibling card on the same prefix. Do not reuse the old finding id.

## Uncombined pair

If two GROUNDED cards share an object, token, or actor and no chain card links them, write the hop question the same turn. Intensify is one leak; this is two primitives.

## Protocol vs abuse

A public JS `client_id` / `client_secret` is fuel. On **your** test client, check `redirect_uri` and PKCE. Do not open a real victim mailbox or dump production users. Program “do not access customer data” is not a freeze on protocol checks.

## Stop conditions for the hunt

Do **not** stop because N findings exist or because hours passed. 3–5h on one target is expected.

Hunt-over only when:

- operator says `dayan` / `hunt over` / `report now`, or
- `scripts/next_action.py` returns `idle-map` (named coverage, MATRIX, and harvested ids are deep / parked-with-reason / blocked-prereq / untestable)

Operator `step 2` proves the current queue, then mapping continues.

## Stop conditions for a class

- three similar non-signals on the same route family → park class on that family
- `BLOCKED-PREREQ` → other work
- operator stop
- out-of-scope hit
