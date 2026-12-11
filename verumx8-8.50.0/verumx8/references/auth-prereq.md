# Auth and prerequisites

High-payout classes need actors. Missing actors are not negatives.

## AUTH.md

Record only non-secret references:

- actor id, role, tenant
- how the session is held (`cookie | bearer | api-key`) with `env://` or “operator browser” — never raw cookies
- objects each actor owns (ids if the operator pasted them)
- liveness URL if known
- missing roles

## Rules

- 0 actors — public surface only. IDOR/BFLA/BOLA stay `BLOCKED-PREREQ`.
- 1 actor — self-object tests and some CSRF/state checks. Cross-user stay blocked.
- 2+ actors — access-control becomes TESTABLE when object ids exist.

Do not write “no IDOR found” when the class was blocked.
Do not mark a MATRIX cell `expected-deny` for cross-user while the second actor is missing — that cell is `blocked-prereq`. `deny-ok` is retired.

## Identity four

For every access-control card in Step 2, record four outcomes on the same request shape: unauth, actor A, actor B, stale/expired session.

- Unauth 200 with the object = missing auth, not IDOR. Separate card.
- Only A’s own object = self-object. Critic kills IDOR.
- Stale session still 200 = session-lifetime card, not the same as BOLA.
- BOLA needs A’s token + B’s object (or A-B-A for write).

## Batch IDs

A single-id `expected-deny` does not close the family. Same object type with `ids[]=`, `id=1,2`, `ids=1,2`, or GraphQL `nodes(ids:)` is its own MATRIX/COVERAGE row.

## Session health

Before a Step 2 access-control batch, hit the AUTH liveness URL (or a cheap self-object GET). Dead session is not a negative finding. Refresh or ask the operator; then rerun.

## Human gate

Do not try to beat CAPTCHA or MFA from the terminal.
If registration is an open API with no human check and program rules allow test accounts, the host may create throwaway testers and record them in `AUTH.md` without secrets in markdown.
If a mailbox, CAPTCHA, or SSO is required, ask once and keep mapping public surface.

## Objects

An IDOR card without an owned object id is `GROUNDED` at best, not `TESTABLE`.
Do not use real customer ids. Operator test accounts only.
