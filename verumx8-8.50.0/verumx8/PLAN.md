# VerumX8 build plan

Build order. Each step is checked before the next.

1. Spec lock — this file. No jailbreak. File-first memory. Role split. Grounded discovery.
2. SKILL.md spine — frontmatter valid, less than 500 lines, pointers to references.
3. Ingest + scope + operator rules.
4. Session, anti-hallucination, grounding.
5. Roles, product brain, EV, intel, auth, OOB, critic, WAF, modes.
6. Methodology + report quality.
7. Assets — session card, hypothesis card, report template, engagement skeleton.
8. Validate YAML/frontmatter, line counts, forbidden content, internal links.
9. Zip only. Do not install into ~/.grok/skills or user skill path.
10. v8.12 — coverage ledger, MATRIX.md, queue promotion, host-native Step 1 parallel, JS/intel mandatory lenses, title cap. No swarm, no jailbreak.
11. v8.13 — Intensify, docs-contrary, client-sent control, version-drift lens, conditional fingerprints, LLM-without-chain kill, platform severity. No BanKai pack.
12. v8.14 — oracle confirm bar, shape-missing + variants, 401/403, value-hint, uncombined pair, clean-room/reset, protocol-vs-abuse, disclaimer-not-stop, WAF-not-finding, static-lead-only, severity never-raise. No v7 Python.
13. v8.15 — native BanKai ideas only: A-B-A, logic count, idempotent-race WEAK, T1 surface order. No pack copy.
14. v8.16 — native ABH ideas only: sibling hop, naming anomaly, auth-aware remap, identity four, packet-first sign, public-UI refute, GQL field-level, incomplete-patch new id. No tool zoo.
15. v8.17 — property-level MATRIX, canary money, no pipe-to-shell, trusted-proxy headers. No BBA agent pack.
16. v8.18 — batch IDOR, confirm≠stored, finding-triggered BFLA/export, Step 2 session health. No 28-agent pack.
17. v8.19 — audit fixes: redirect/mutate gates, OOB exact+PID, compact/js loss flags, AUTH env-only, coverage/queue/critic wording. No SQLite executor.
18. v8.20 — MATRIX expected-allow/deny, EV hint≠impact, tractability park, standalone queue, more proof bars, untrusted-target, coverage dimensions, browser-as-sensor, js quoted/fetch routes, compact method. Still no SQLite/benchmark.
19. v8.21 — Hard Rule: operator-named target = authorization (never ask permission docs). Operator latest order beats RULES methodology gates (auto-scan etc.); journal OPERATOR-OVERRIDE. Still refuse jailbreak, DoS flood, victim-data abuse, inventing evidence.
20. v8.22 — Hunt kernel always-loaded: product-first, Intensify, identity-four, one next-action. Joint-triggered probes (no Step 1 catalog). HAR/XHR instance harvest. Tool-written observations + promote gate. XSS execution + injection differential oracles. Package: one name per helper; generated REPORT/PoC/PROOF dumps not shipped. Confidence labels include BLOCKED-ENV and TOOL-ABSENT. SESSION cap 60. Scribe FINDINGS only after Critic SURVIVES + observation id.
21. v8.23 — Coverage-gated hunt: finding count and clock are not stop conditions. `step 2` proves then returns to mapping. `next_action` emits harvested-id hops (export job, /api/v1/users) and open COVERAGE/MATRIX rows. Hunt-over only on operator `dayan`/`hunt over`/`report now` or named rows deep/blocked.
22. v8.24 — Global live-map: OpenAPI/JS are hints. `discover_surface.py` treats 401/403 as live prefixes. `next_action` never idle-maps prose coverage gaps (`map-gap` → keep mapping). Leaked-id hops use *observed* API prefixes, not one product's paths. `_is_deep` is exact-path only so a deep parent cannot hide siblings.
23. v8.25 — Authenticated ffuf recon (`ffuf_recon.py` + `assets/wordlists/api-recon.txt`). Hits merge into hunt-state; unfuzzed live prefixes are `map-gap`/`ffuf_recon`; live hits are `recon-hit`. Fallback HTTP probe if ffuf absent.
24. v8.26 — Stronger discovery: robots/sitemap/OpenAPI path extract; more JS; ffuf recursion on 200/403 dirs (`/export` → `/export/jobs`); SecLists merge when present.
25. v8.27 — auth_crawl (XHR/links), graphql_recon (introspect+suggestions), param_mine (reflected/delta params); next_action schedules them as map-gap / recon-hit.
26. v8.28 — Form POST crawl harvests XHR-only instance ids; source-map sourcesContent → hinted paths; POST/JSON param canaries; next_action hunts those (not idle/jwt).
27. v8.29 — Click/data-url handlers; webpack lazy chunks; PUT urlencoded + header canaries; browser-sensor clicks controls.
28. v8.30 — `recon_pass.py` one-pass orchestrator; per-identity unauth/A/B delta; hash/pushState router paths → next_action.
29. v8.31 — recon_pass runs authenticated fuzz by default; follows router views for XHR; records GET-dead POST-live paths.
30. v8.32 — Fail-closed: unfinished recon_pass cannot idle/tourism. Coverage leftover derived from hunt-state. JS-only WS/SSE scheduled.
31. v8.33 — Identical 200/401 walls collapse (not N hits). Leftover unfuzzed prefixes stay scheduled.
32. v8.34 — Hash-view 404 → `{prefix}/{view}` API; GraphQL nested INPUT fields; required POST body keys vs empty `{}`.
33. v8.35 — Concatenated JS URLs (`API+"/invoices/"+id`), client gql/query/mutation documents when introspection is off, SPA `path: 'invoices/:id'` configs → hunt-state + next_action.
34. v8.36 — Worker/serviceWorker/importScripts bodies, two-arg XHR `open(method, path)`, click/wizard `location` hops → hunt-state + next_action.
35. v8.37 — iframe/frame documents, `<link rel=modulepreload|preload|prefetch>`, JSON/`__NEXT_DATA__` bootstrap blobs → hunt-state + next_action.
36. v8.38 — `Link`/`Location`/`Refresh` headers, web-app manifests (`start_url`/shortcuts), `atob`/`decodeURIComponent` decoded paths → hunt-state + next_action.
37. v8.39 — `<base href>` relative href/src, `<script type=importmap>` chunks, `fromCharCode` / `\x2f` / `\u002f` decoded paths → hunt-state + next_action.
38. v8.40 — `new URL()` constructors, HTML `<meta http-equiv=refresh>`, CSS `url()`/`@import` (inline + linked) → hunt-state + next_action.
39. v8.41 — JS backtick template-literal `/…`, `new Request()`, SPA `router.push`/`navigate` hops → hunt-state + next_action.
40. v8.42 — HTML-entity href/src, `<template>`/`srcdoc`/`object data`/`embed`, `sendBeacon` → hunt-state + next_action.
41. v8.43 — Hash-view captured XHR (Playwright optional), first WS/SSE message frames, GET-dead PATCH/JSON JS methods → hunt-state + next_action.
42. v8.44 — Open `shadowRoot` innerHTML, first-scroll/IntersectionObserver XHR, 2–3 click wizard hops → hunt-state + next_action.
43. v8.45 — XBOW-style coordinator wave: disjoint leftover jobs, debrief merge, deterministic guardian_scope. Same model; Python does not hunt.
44. v8.46 — Isolated replay validator: `promote.py` requires hunt OBS **and** a distinct replay OBS (same route, class-fit). Hunter OBS alone DENIED.
45. v8.47 — Grounded sink leftover: `oracle-sink` (`xss_oracle`/`injection_oracle` on that param) beats jwt tourism; not a catalog.
46. v8.48 — Second-look on high-EV touched; COVERAGE.md from hunt-state; 429 leftover returns; guardian blocks collection DELETE; WS frame paths are hunt jobs.
47. v8.49 — Skip gates: default hunt OBS role; promote requires replay role + promotions.jsonl; findings_gate; debrief refuses false deep; sinks[] from JS/HAR; identity-four leftover; optional Wayback/gau; guardian fetch context.
48. v8.50 — Wave uniqueness (path, kind); mass-assign/gql-field/batch-id/invite-token/tenant-escape/session-health leftovers; DOM sinks; HAR ingest without recon; HTTP helper OBS; Playwright TOOL-ABSENT fail-open.
