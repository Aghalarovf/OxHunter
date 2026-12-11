# Logic joints

Questions, not a payload pack. Use in Step 1 while filling `PRODUCT.md` and `GRAPH.md`.

## Find the machine

Signals: `status` / `state` / `step` fields, wizard URLs, `pending → paid → done`, disabled UI until a prior call.

For each machine write:

- states
- who may call each transition
- what must stay true (money, stock, “once”, “only owner”)

Then ask:

- Can a later step run while an earlier state is still open?
- Can the terminal step run twice?
- Can the record go backward and get edited?
- Can actor B drive actor A’s state?
- Does the client send `status` / `role` / `balance` / `mfa` / `price` that the server trusts?
- Did docs or UI forbid a transition that the API still performs?

## Money and quota

- price, qty, currency, discount on the client
- one-time code / coupon / trial
- per-user cap that aliases (new email, new org)
- refund / credit that can loop
- currency conversion / rounding on the client
- gift-card or wallet debit on a test instrument only

Canary money only: `0.01`, operator test coupon, or a sandbox flag. Do not place a real charge to prove a joint.

If a flow is `create/topup → token → confirm`, check whether `confirm` rereads `amount`/`qty` from the client. Stored-intent vs request-intent mismatch is a logic card. Prove with canary values only.

If the host cannot do a true race, still write the hypothesis. Do not spray the target to invent a window.

A working `Idempotency-Key` or a stable `409 already-used` on every extra call is a defense note, not a CONFIRMED race. Race stays hypothesis until two successes land in one window on a test object.

Step 2 logic cards need a count on disk: how many extra redeems, how much test credit moved, how many extra seats. “Looks wrong” without that number is Critic WEAK.

## Identity transitions

- invite accept, account merge, OAuth link, role upgrade
- password reset / magic link token in referrer or next-URL
- MFA skip on an alternate path

## Integrations

- webhook body trusted more than its signature
- idempotency key replay
- “paid” coming from a callback you can aim

Each yes becomes a taint/chain card, not a finding.
