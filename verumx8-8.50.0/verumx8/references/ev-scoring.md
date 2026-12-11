# Expected value

Score every live hypothesis. Recompute when intel or scope changes.

```
EV = impact * exploitability * in_scope * (1 - duplicate_risk) * chain_bonus / max(effort, 1)
```

`impact` and `exploitability` and `effort` are 1–5. `in_scope` is 0 or 1. `duplicate_risk` is 0–1. `chain_bonus` is 1.0–2.0.

## Impact (1–5)

5 — account takeover, cross-tenant data, payment theft
4 — PII of other users, admin action
3 — authenticated sensitive read of another user
2 — low-sensitivity IDOR, CSRF on important but limited action
1 — self-XSS, missing email spoof controls, verbose error

## Exploitability (1–5)

5 — pre-auth, one request
4 — one logged-in victim click or simple ID change
3 — two accounts, no special race
2 — needs chain or unusual client
1 — needs victim to paste JS into console

## Duplicate risk (0–1)

Use `INTEL.md`. Raised disclosed siblings, very generic missing SPF, and copy-paste CORS findings score high duplicate risk.

## Chain bonus (1.0–2.0)

1.0 — single hop
1.3 — two grounded hops that meet a product joint
1.6 — three hops with a token/object flowing
2.0 — reaches ATO, cross-tenant, or payment joint and every hop is at least GROUNDED

Do not apply 2.0 to a fantasy chain. Ungrounded hops stay 1.0.

## Effort (1–5)

5 — needs lab, race, or missing env
1 — one parameter flip already grounded

## Queue rule

Work the highest EV `TESTABLE` card that already passed promotion in `references/queue.md`.
If the top cards are `UNGROUNDED`, spend one Hunter turn grounding rather than jumping to a low-EV commodity class.
Never burn a turn on EV 1 cards while an EV 4+ `BLOCKED-PREREQ` could be unblocked by a single ask-list item.
Never queue a P1 title whose impact_sentence is missing.
A live leak that names another object outranks a commodity class of equal effort — raise `chain_bonus` and hunt the hop before XSS/SQLi tourism.

## Value hint

If the path matches `pay|checkout|admin|reset|invite|export|oauth|sso|payout|refund`, raise **hunt order** for `scripts/next_action.py`. Do not add +1 to impact. Impact stays what the evidence can carry.

T1 surface (SSO, payment, admin, API gateway) stays eligible as the next action while those families are `unknown` or `shape-missing`. Do not spend the turn on marketing XSS while a T1 cell is empty. T1 is hunt order, not a class pack. Never pick jwt/protocol/race tourism over a leak/instance hop.

## Uncombined pair

Each Session Card scan `HYPOTHESES.md` for two `GROUNDED`/`TESTABLE` cards that share an object or token and have no chain card. That pair outranks a new XSS class of equal effort.

## Tractability

If the last three attempts on a card made no new GRAPH/TAINT/MATRIX cell, park it for one turn even if EV is high. Work a tractable sibling. High EV with no progress is a dead branch, not a mandate to loop.
