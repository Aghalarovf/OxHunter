# Recon lenses

From Shannon’s recon split. Use when mapping, not when claiming bugs.

## Horizontal

Endpoints that take an object id. Who owns the object? Can another role request the same id?

## Vertical

Admin, staff, internal, debug, export, impersonate. What does a normal session get vs 403?

## Context

Multi-step flows where order matters. Checkout, invite, reset, KYC, payout. Same as `logic-joints.md`.

## Version drift

Map `/v1` `/v2` `/legacy` `/internal` `/mobile` `/staging` only when in-scope or linked from in-scope JS. A control fixed on v3 can still be open on v1. Each version family gets its own `COVERAGE.md` row.

If the operator allows archive lookup (Wayback / gau already in PATH), treat returned **in-scope** old paths as version-drift rows. Third-party archives do not widen scope.

## Status and shape

- `401` — surface exists; do not call it dead.
- `403` — observed deny; still a MATRIX cell.
- Soft-404 twin of the not-found page — not `deep`.
- Runtime XHR/fetch seen in a browser session — own `COVERAGE` row, not the same as a static `<a href>`.
- Same path, different body kind (JSON vs form vs GraphQL vs multipart) — own row. Do not collapse.

Write the lists into `ASSETS.md` / `PRODUCT.md`. Do not mark a lens complete because one scanner class was quiet.

## Docs are not the surface (any target)

OpenAPI, Swagger, sitemap, and robots are **hints**. The live authenticated origin is the surface.

- After login, `scripts/discover_surface.py` then authenticated `scripts/ffuf_recon.py` (ffuf if on PATH) on every live prefix. Hits → `hunt-state.ffuf_hits` → `next_action` `recon-hit`.
- `401` / `403` = the path exists. Never call that prefix dead.
- One `404` on `/api/v2/invoices` does not kill `/api/v2/projects/{id}/invoices/{id}` or `/api/v1`.
- `touched` (one GET) is not `deep` (class-fit oracle or identity-four on that family).
- If coverage names a joint without a URL (invite, webhook, wallet commit), that is a `map-gap`: keep discovering, do not `idle-map`.

## Conditional fingerprints (questions only)

Ask these only when a header, script path, or schema already showed the stack. Do not spray CVE names on an unknown app.

- Next.js / `_next/static` — does a middleware-shaped request reach a route the UI treats as gated?
- Filter/search APIs with `__contains`, `where[...]`, `$regex` — can the filter read another tenant’s field? Treat as IDOR-shaped, not a DBMS cookbook.
- Two parsers (CDN/proxy + origin) — add a `PARSER_DIFF` edge guess on `GRAPH.md` if Host/path/method disagree. Prove later.
- LLM/chat/summarize/agent feature — plant a canary only to see if a tool or export fires. Standalone “ignore instructions” with no data/action is not a finding (`references/critic.md`).

## JS / schema extract (mapping only)

From in-scope JS, OpenAPI, or GraphQL, collect into `ASSETS.md` / `GRAPH.md`:

- hidden `/api`, admin, export, webhook, invite, preview routes
- concatenated JS URLs (`API+"/invoices/"+id`), SPA `path:` configs, client gql documents when introspection is off
- worker/serviceWorker/importScripts bodies, two-arg XHR `open(method, path)`, click/wizard `location` hops
- iframe/frame documents, `modulepreload`/`preload`/`prefetch` chunks, JSON/`__NEXT_DATA__` bootstrap blobs
- `Link`/`Location`/`Refresh` headers, web-app manifests, `atob`/`decodeURIComponent` decoded paths
- `<base href>` relative links, importmap chunks, `fromCharCode` / `\x2f` / `\u002f` decoded paths
- `new URL()` constructors, HTML meta-refresh, CSS `url()` / `@import` (inline and linked stylesheets)
- JS backtick template-literal `/…`, `new Request()`, SPA `router.push` / `navigate(` hops
- HTML-entity href/src, `<template>` / `srcdoc` / `<object data>` / `<embed>`, `sendBeacon`
- Hash-view captured XHR (Playwright optional), first WS/SSE message frames, GET-dead PATCH/JSON methods
- Open `shadowRoot` innerHTML, first-scroll/IntersectionObserver XHR, 2–3 click wizard hops
- GraphQL operation names
- client-sent `status` / `role` / `price` fields
- redirect or allowlist patterns
- hardcoded in-scope URLs
- secret-shaped strings — record the location; a string is not a finding

Prefer `scripts/js-extract.py` on large bundles. If no parser exists, sample for those tokens and stop. Do not claim a Webpack AST pass by eye.
