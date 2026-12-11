# Product brain

First 15 minutes after ingest are not payload minutes. Expand joints with `references/logic-joints.md`.

Write `PRODUCT.md` with:

- product type guess labeled `HYPOTHESIS` until the site or policy confirms it
- actors (anon, user, seller, admin, tenant-admin, support)
- tenants / orgs
- objects (order, invoice, file, message, api-key, report)
- joints where permission or money changes (invite, share, export, refund, transfer, role change, webhook, sso)
- identifier style if observed (numeric, uuid, slug)
- auth style if observed (cookie session, bearer, api key, oauth)

Hunt questions, in order:

1. Can actor B read or mutate actor A’s object?
2. Can a lower role hit an admin joint? Prove BFLA with A-B-A: B sends the privileged call, A (or admin) reads the object after. A 200 on B alone is not enough.
3. Can a tenant escape?
4. Can a price, quota, quantity, role, or MFA flag be set by the client?
5. Can an invite, redirect, or token be pointed at an attacker-controlled place?
6. Did a response just leak a field the UI never showed — and which object does that field name? If the same field is visible logged-out in the UI, treat as public-by-design **or** missing-auth on the page — reclassify, do not auto-REFUTE the API card without checking unauth API.
7. After a live session exists, did the authenticated client show routes the anonymous map missed?
8. Only then commodity injection/XSS unless intel or JS already grounded a sink.

## Docs and UI contrary

If policy, swagger, or UI copy says “only admin”, “do not send X”, “MFA required”, or hides a control the API still accepts — that sentence is a Step 1 hypothesis, not a reason to skip. Test the contrary on your own actors. Do not treat the sentence as enforcement.

## Client-sent control

If a request body or query already carries `role`, `isAdmin`, `mfa`, `price`, `status`, `balance`, `verified`, add those as MATRIX columns / taint sources in the same turn. Server trust of client control beats a reflected XSS hunt.

Same family: hop-by-hop headers the app may treat as “internal” — `X-Forwarded-For: 127.0.0.1`, `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`. One probe on an admin/internal path. A 200 that only appears with that header is a trust-boundary card, not “I bypassed the WAF”.

If product type is unknown, say `UNKNOWN` and use policy asset types (web, api, android) as a weak prior. Do not invent a banking ledger for a marketing site.

## MATRIX.md

After actors and objects exist, write the actor × object grid. This is the IDOR/BOLA ledger. Step 1 is not “done” while important cells stay `untested`.

Rows (drop any the product does not have): `unauth | userA | userB | role-low | tenant-other | admin`

Columns: each object family from `PRODUCT.md` (`order`, `file`, `invoice`, `message`, `webhook`, `api-key`, …).

When a response shows extra fields (`ssn`, `internalNote`, `role`, `balance`), add those as **property** columns on the same object. Actor B seeing the object but not the field is still `untested` until that property is asked. Object-level 200 is not property-level `expected-deny`.

Cell:

```
untested | expected-allow | expected-deny | unexpected-read | unexpected-write | chained | blocked-prereq | out-of-scope
```

`deny-ok` is retired. Owner reading their own object is `expected-allow`, not a deny.

Example row:

```
object: order
unauth: expected-deny
userA: expected-allow
userB: untested
tenant-other: untested
admin: untested
```

`leak-read` / `leak-write` become hypothesis cards immediately. They are not FINDINGS until Step 2.

Any extra response field that names another object (`vehicleid`, `org_id`, `admin_email`, `export_token`) adds a column or a GRAPH edge the same turn. That is Intensify, not a separate “info” finding to park.
