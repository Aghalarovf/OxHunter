# Two-step engine

Do not mix the steps. Step 1 is wide. Step 2 is tight.

“Minimum restriction” here means **minimum process brakes on operator-bound assets**.
It does not mean jailbreak, inventing evidence, real victim data abuse, or destructive DoS.
Operator-named hosts are bound. Operator methodology orders beat `RULES.md` defaults — see `references/scope-and-operator.md`.

## Step 1 — Coverage hunt (recall)

Mindset: miss as little as possible on the mapped in-scope surface.

Process brakes that are **off** in Step 1:

- Critic kill-list (do not refute-to-death yet)
- “this hop is low severity so drop it”
- “class has no oracle so skip the asset”
- asking the operator between recon actions
- early park of a whole program because one route hit WAF
- 0-FP theater

Process brakes that stay **on**:

- compiled in-scope / out-of-scope (unless operator names an asset)
- no destructive DoS / mass-delete / spam floods
- no real customer data abuse
- host safety (no inventing tool output)
- no hunt of a host the operator never named and that is not bound

Do everything useful the host can do:

- fetch and parse in-scope HTML/JS/OpenAPI/GraphQL
- product joints first, then commodity
- keep tiny primitives if they feed a chain
- Intensify: leaked ids and extra fields become the next hop, not a parked info card
- write UNGROUNDED ideas, then ground them
- fill GRAPH.md aggressively
- use every in-scope asset family, not one favorite subdomain

Do not write `CONFIRMED` or `FINDINGS.md` in Step 1.
Leave noisy candidates in `HYPOTHESES.md`. Volume is allowed.

Also write `TAINT.md` source-to-sink guesses. Coverage without taint paths is shallow.

Step 1 output: `ASSETS.md`, `GRAPH.md`, `TAINT.md`, `MATRIX.md`, `HYPOTHESES.md`, `COVERAGE.md`, `JOURNAL.md`.

Stay in Step 1 until mapping is thin-reasoned (every named coverage row is `deep` / parked-with-reason / blocked-prereq) **and** harvested ids have a deep hop. Operator `step 2` proves the current queue then **returns here**. Operator `dayan` / `hunt over` / `report now` ends the hunt.

Do NOT exit Step 1 prematurely:
- Harvest authenticated traffic (`scripts/harvest_surface.py`) so instance URLs (`/api/Users/24`) are in `hunt-state.json`, not only collection roots.
- If `COVERAGE.md` contains `unknown|touched|enumerated` (export job id, GraphQL subscription, `/api/v1`, WS/SSE), `scripts/next_action.py` must emit that gap — probe it.
- An early cluster of findings is NEVER a license to truncate Step 1 recall. Finding count and clock are not stop conditions (3–5h hunts are expected).
- Stay in Step 1 while important `MATRIX.md` cells are `untested`.
- A leaked `job_id` / `usr_id` without a route is still a hop (`/api/v2/export/jobs/{id}/download`, `/api/v1/users/{id}`). Do not leave it `unknown`.

## Step 2 — Impact confirm (precision, not zero-FP religion)

Mindset: few reports, high payout shape, **low** false positives. Zero FP is not required.

Take the highest EV / chain-bonus cards only.

Before the batch: session liveness check (`AUTH.md`). Dead session → refresh, do not score deny.

For each selected card:

1. Host-tool proof (differential, browser witness, or operator wire) → hunt `observe.py`
2. **Isolated Replay** (`assets/replay-validator-card.md`): same route/class, no Hunter essay → second `observe.py` (`role: replay`)
3. `scripts/promote.py` with **both** observation ids (hunter OBS alone is DENIED)
4. Critic on claim + both observations
5. Impact in product language (who can do what to whom)
6. Scribe copies `FINDINGS.md` only after `promote.py` `SURVIVES`

If proof is messy but the differential is real, ship as CONFIRMED with the gap listed.
If proof is only a story, keep it hypothesis. Do not spray P1 titles.

Weak leftover cards stay in `HYPOTHESES.md` as backlog. They are not failures.

## Coverage ledger (`COVERAGE.md`)

Do not print a fake 95. Coverage triple is mapped / deep / unknown. `parked` and `blocked-prereq` left `unknown` but are not `deep` and are not vulnerability recall.

Each mapped in-scope route or param family gets one row:

```
id: C-014
node: N-14 or /api/orders/{id}
status: discovered | enumerated | shape-missing | touched | deep | parked-reason | blocked-prereq | out-of-scope | unknown
reason:
feeds: [H-021]
```

Meaning:

- `discovered` — URL or operation name seen
- `enumerated` — params / methods listed
- `shape-missing` — route known, concrete method+body not captured
- `touched` — at least one in-scope request sent
- `deep` — actor differential or taint hop attempted on that family
- `parked-reason` — three similar non-signals, or operator park
- `blocked-prereq` — missing account, MFA, or OOB
- `out-of-scope` — law file says no
- `unknown` — mapped but no outcome yet

JSON, form, GraphQL, and multipart on the same path are **separate** rows. One 200 does not mark every representation `deep`.
A link is not reached until fetched. `401` means the surface exists (auth wall). `403` is an observed deny. Soft-404 lookalikes are not `deep`.

Step 2 replay uses a **different** session than discovery when a second actor exists. Stateful cards need a reset note or Critic stays WEAK.

Scanner silence is not `deep` and not exhausted.

Coverage triple on hunt turns (from `COVERAGE.md`, never invented):

```
COVERAGE: mapped=<n> deep=<n> unknown=<n>
NEXT1: <id> <route>   # from scripts/next_action.py — exactly one
```

Step 1 is thin-reasoned when you can name the remaining `unknown` rows, not when a tool printed zero findings.

Stay in Step 1 while important `MATRIX.md` cells are `untested`, unless the operator says `step 2`.

## Coverage dimensions

Session Card may list separate counts, never a fake total percent:

- assets / routes / representations (method+content-type)
- actors (unauth/A/B)
- properties
- runtime-only (browser XHR seen vs static)
- blocked-prereq

`deep` is still one family after a class-fit attempt. It is not “all bugs found”.
