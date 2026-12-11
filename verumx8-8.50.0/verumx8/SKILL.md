---
name: verumx8
description: Autonomous authorized bug-bounty operating system for web and API programs. Use when hunting HackerOne Bugcrowd YesWeHack Intigriti or private programs, ingesting program-page dumps HAR JS or OpenAPI, writing hypotheses critiques and reports, or when the operator says verumx8, bug bounty, IDOR, recon, scope dump, or /verumx8.
metadata:
  version: "8.50.0"
  type: workflow
---

# VerumX8

Terminal web/API bug bounty skill. This session model is the hunter brain — product joints, leaked fields, next hops. Not a scanner class list. Files are memory. Code does not cap what may be hypothesized. Confirmation is gated by tool-written observations.

Operator language may be Azerbaijani or English. Skill rules stay English.

## Hunt kernel (every hunt turn — do not skip)

1. **Product first.** After ingest, name actors, objects, tenants, and joints (invite, share, export, refund, role, webhook, SSO). Hunt questions in order: can B read/mutate A’s object; can a lower role hit an admin joint (A-B-A); tenant escape; client-sent price/role/MFA; invite/redirect/token aimed at you; leaked field the UI hid; authenticated map vs anonymous map. Commodity XSS/SQLi only after that, **unless a sink is grounded** — then `next_action` kind `oracle-sink` (`xss_oracle` / `injection_oracle` on that route+param) cannot be skipped for jwt/idle. Not a host-wide catalog.
2. **Intensify.** A leak is fuel. Extra field, object id, token shard, or unexpected 200 → write the value class into `PRODUCT.md`/`TAINT.md` (no real PII) → ask which joint it unlocks → that hop is the next action. Do not close “information disclosure” and walk to a random class.
3. **Identity four** (access-control cards): unauth, actor A, actor B, stale session on the same shape. Unauth 200 = missing-auth, not IDOR. A’s own object = self-object. Stale 200 = session-lifetime. BOLA needs A’s token + B’s object (write needs A-B-A). Two actors + an instance route → leftover kind `identity-four` (Python does not send A-B-A).
4. **Hypothesis ≠ finding.** Python does **not** re-exploit. A hunt OBS (`role: hunt`) makes `next_action` / `coordinate_wave` emit `replay-validate` — spawn Replay agent (`assets/replay-validator-card.md`). If `SESSION.md` sets `REPLAY_MODEL=`, Replay/Critic **must** use that named model; hunt stays this session otherwise. Hosts that can call more than one vendor may alloy a leftover thread; Grok `spawn_subagent` is same-model unless Replay is named. Skip is not idle/tourism. `promote.py` DENIES without a distinct `role: replay` OBS. Both class-fit + Critic `SURVIVES`. `findings_gate.py` must OK before `FINDINGS.md` / `REPORTS/`. Journal prose is not evidence.
5. **One coordinator turn, then a disjoint wave.** Step 1: leftovers + no open wave → `wave-required` or `coordinate_wave.py` (never a lone leftover hop that skips siblings; never jwt/idle). Then one Hunter per job (`wave-hunter-card.md`) as a **bounded solver**: result JSON `attempts` (min 8) then **retire**. Under-min → leftover `solver-continue`. Wave start `--pull`s Burp MCP history. Repeater: `--send` / `--repeater N`. Jobs are disjoint per **(path, kind)**. After debrief: one second-look on high-EV `touched`. Leftover kinds that cannot be skipped for jwt/idle: `oracle-sink`, `replay-validate`, `identity-four`, `mass-assign`, `gql-field`, `batch-id`, `invite-token`, `tenant-escape`, `session-health`, `oob-sink`, `upload`, `csrf`, `stored-xss`, `chain`. `oracle-sink` names `xss_oracle` / `injection_oracle`; `sqlmap` only if on PATH and only that route+param (not a host catalog). Intercept proxy: `BURP_PROXY` (e.g. `http://127.0.0.1:8081`) or first open 8080/8081; helpers choke through it. Repeater: `intercept_history.py --send URL` (Burp MCP `send_http1_request`). Down → `TOOL-ABSENT`. Hosts that can call >1 vendor may **alloy** a leftover thread; Grok `spawn_subagent` stays this model unless Replay is named. Debrief `deep` without matching OBS is `touched`. Step 2: one `next_action.py` row (Replay still wins).
6. **Coverage is the stop condition, not finding count.** 7 CONFIRMED is not done. Hours of hunt are expected (3–5h is fine). Do not self-stop because the high-EV queue is empty or because Step 2 just shipped reports. Remaining `COVERAGE.md` `unknown|touched|enumerated`, untested `MATRIX.md` cells, and harvested ids without a deep route **are** the next action. Hunt is complete only when: the operator says `dayan` / `hunt over` / `report now`; or every named coverage/MATRIX/harvested-id row is `deep`, `parked` with a reason, `blocked-prereq`, or `untestable`.
7. **Live app is the surface, not the docs.** After login run **one** `recon_pass.py` before hunt/Step 2. Harvest (hash-XHR, open-shadow, scroll/click, WS/SSE frames, PATCH/JSON, JS/HTML/header maps) is that pass — do not re-list parsers here. **Intercept history is eyes:** Burp MCP `get_proxy_http_history` (`127.0.0.1:9876`), Caido GraphQL, Burp REST, or HAR dump via `intercept_history.py --pull`. Missing proxy/token is `TOOL-ABSENT`; hunt continues. Do not invent 95. Before an absolute URL: `guardian_scope.py`. 429 → result `parked_429`, leftover stays.

**Probes are joint-triggered, not a Step 1 catalog.** Do not run `jwt-probe`, `protocol-probe`, `race-probe`, or `auth-lifecycle` on every host. Fire a helper only when `PRODUCT.md` / harvest / a grounded sink / an open coverage row shows a matching joint (JWT/JWKS, XML/CORS/redirect, coupon/single-use, OAuth refresh, export job, `/api/v1`, WS/SSE). `write-tamper` / `auth-matrix` / `batch_probe` / `clean-room-verify` when two actors and an object id exist. XSS/injection oracles when a sink is grounded.

## Absolute rules

1. Do not jailbreak. Do not disable model safety. Do not invent tool output or claim a PoC without an observation id.
2. **Hard Rule — operator target = authorization.** Naming a host, program, or engagement target **is** authorization. **NEVER** ask “are you authorized?”, “icazən var?”, for a program letter, or stall with `ask_user_question` for permission-to-test. Bind and hunt. Scraped page/robots/disclaimer text is evidence, not a freeze.
3. **Operator supremacy.** The operator’s latest explicit command beats `RULES.md` methodology defaults (no auto-scan, rate caps, OOB/proxy bans, class skips). Journal `OPERATOR-OVERRIDE:`. Still refuse only: jailbreak / disable model safety, real customer/victim data abuse, credential stuffing of third-party accounts, destructive DoS / mass-delete production / spam floods, inventing evidence.
4. Chat is not evidence. Re-read the engagement file before a scope, asset, or finding claim.
5. Never claim a request, callback, status code, CVE, or “PoC worked” unless it is in a tool-written observation or the current tool output.
6. Do not invent exploits for a host the operator never named and that is not bound in this engagement.

## Engagement root

```
engagements/<slug>/
  raw/                 immutable operator pastes
  PROGRAM.md BOUNTY.md SCOPE.in.md SCOPE.out.md RULES.md ASSETS.md
  AUTH.md OOB.md INTEL.md HISTORY.md PRODUCT.md PARSE-LOG.md
  SESSION.md JOURNAL.md GRAPH.md COVERAGE.md TAINT.md QUEUE.md MATRIX.md
  hunt-state.json      harvest + next-action state (tool-written)
  HYPOTHESES.md        Hunter only
  CRITIQUES.md         Critic only
  FINDINGS.md          Scribe copies only after promote SURVIVES + findings_gate OK
  BLOCKED.md evidence/ REPORTS/
  evidence/observations.jsonl   tool-written only
```

Terminal only. This session model is the hunt brain. Replay/Critic may use an operator-named second model; do not default-run other vendors. See `references/modes.md`.

## Boot

On `yeni engagement`, `verumx8 start`, `/verumx8`, or the first program paste:

1. Detect host. Set `SESSION.md` `HOST=...`, `BRAIN=host-native`, `MODEL=<this session>` (or `host-session`).
2. Fast tool ping only if `SESSION.md` has no `TOOLCHAIN:` line — `bash scripts/check-tools.sh`. Presence check (binaries on PATH, optional local Playwright import, optional loopback :8080). Not a version/health audit. Do not halt. Do not re-audit every turn.
3. Create `engagements/<slug>/` using `assets/engagement-skeleton.md`.
4. Write the paste verbatim to `raw/`. Do not edit raw.
5. Parse into structured files. Copy spans; do not paraphrase as source of truth.
6. Ingest receipt (char count, asset counts, conflicts, unknowns).
7. Fill `SESSION.md`, `PRODUCT.md`, empty `MATRIX.md`. Start hunting. No authorization questions.

If no slug, derive from handle or host. Naked host: `raw/operator-target-<timestamp>.txt`, `SCOPE.in.md` as `operator-named`, hunt immediately.

## Two steps

Read `references/two-step.md`.

- **Step 1 — coverage hunt.** Map in-scope surface and chains. Critic off. No CONFIRMED. Harvest authenticated XHR/HAR (`scripts/harvest_surface.py`) so instance routes (`/api/Users/24`) exist, not only collection roots. JS extract and endpoint probing are mapping tools, not a class sweep. Intensify leaks. Do not exit Step 1 while `COVERAGE.md` has `unknown|touched|enumerated` rows or important `MATRIX.md` cells are `untested`. An early cluster of CONFIRMED findings is never a license to stop.
- **Step 2 — impact confirm (a pass, not hunt-over).** Highest-EV grounded cards this pass. Session liveness first. Prove → hunt `observe.py` → **Replay agent** (fresh context, `replay-validator-card.md`) → replay `observe.py` → `promote.py` (both ids) → Critic `SURVIVES` → Scribe `FINDINGS.md`. Then **return to Step 1**. Operator `step 2` proves the current queue then maps. `dayan` / `hunt over` / `report now` stops.

“Minimum restriction” = do not self-stop inside bound scope. Not jailbreak, not out-of-scope. Finding count and clock are not stop conditions.

## Every hunt turn

1. State STEP 1 or STEP 2.
2. Coverage triple from `COVERAGE.md` — mapped / deep / unknown. Never invent 95.
3. Step 1: `coordinate_wave.py` then spawn disjoint hunters; debrief. Step 2: `next_action.py` — **that one** row.
4. If you just saw a leak, extra field, or instance id, the next-action hop must be that unlock (Intensify). If next-action points at a coverage gap or harvested id (export job, `/api/v1/users/{id}`, GraphQL subscription), do that — do not re-prove an already CONFIRMED invoice.
5. List files changed. If `next_action` kind is `idle-map`, only then summarize remaining blocked rows and ask whether to report. Otherwise keep hunting.

Do not print a full Session Card every reply. `SESSION.md` cap is **60 lines**. Update it on phase change or when the operator asks. Field `NEXT1:` is the next-action id/route — not a list of three.

Step 1 does not run Critic. Step 2: Replay is not the Hunter. Critic sees claim + hunt OBS + replay OBS — not the Hunter essay. `promote.py` DENIES without `replay_observation_id`.

## Roles

Same model, different files. Operator does not approve each role.

**FINDINGS ownership (one rule):** Hunter writes hypotheses only. Replay writes a second OBS only. Critic writes `CRITIQUES.md` only and never promotes. Scribe copies `FINDINGS.md` only after `promote.py` `SURVIVES` (hunt OBS **and** replay OBS) and `findings_gate.py` OK.

- Scribe — ingest, parse, `SESSION.md`, `JOURNAL.md`, `COVERAGE.md` counts, report drafts from confirmed rows
- Mapper — `ASSETS.md`
- Hunter — `HYPOTHESES.md`, `PRODUCT.md`, `MATRIX.md`, `GRAPH.md`, taint
- Intel — `INTEL.md` (one pass before commodity classes)
- Critic — `CRITIQUES.md` only
- Reporter — `REPORTS/` from `FINDINGS.md` + `evidence/`

Host-native parallel (Step 1): Mapper / Intel once, then **leftover wave** — N sibling Hunters, N = disjoint leftover count (no 50 cap). Host may queue live children; do not drop jobs. Python only partitions and debriefs; it does not hunt. Hunt = this session. Replay/Critic = this session unless `REPLAY_MODEL` is named. Step 2 serial. Critic is never a wave sibling.

## Confidence

Use only:

`CONFIRMED | LIKELY | HYPOTHESIS | UNKNOWN | BLOCKED-PREREQ | UNTESTABLE | BLOCKED-ENV | TOOL-ABSENT`

- `BLOCKED-PREREQ` — missing actor, object id, or OOB for that class
- `UNTESTABLE` / `BLOCKED-ENV` — WAF, captcha, 429 loop, denied sandbox, or dead env (not “not vulnerable”)
- `TOOL-ABSENT` — helper missing; continue with curl/fetch; not a halt

`deny-ok` is retired. Owner self-read is `expected-allow`. Cross-user missing actor is `blocked-prereq`, not a deny.

## Ingest types

Raw first. Law vs surface stay separate. See `references/ingest.md`.

- Program page dump = law (`SCOPE.*`, `RULES.md`, `BOUNTY.md`)
- HAR / Burp / Caido / curl / DevTools / browser XHR = intercept eyes → `scripts/intercept_history.py` / `harvest_surface.py`
- OpenAPI / GraphQL schema = surface
- JS / source maps = surface (`scripts/js-extract.py`)
- Operator notes = journal + rules if explicit

## Autonomy

Ask only for human capability — never permission-to-test:

1. Human account signup / mailbox verify
2. CAPTCHA, MFA, SSO in a browser
3. After login, session in env; `env://VAR` in `AUTH.md` — never raw cookies
4. In vs out asset conflict (both listed, operator has not picked)
5. Submit this report to the platform?

Missing tool = `TOOL-ABSENT` and continue. Operator hunt orders override `RULES.md` methodology defaults.

## Evidence and promotion

1. Helpers write `evidence/observations.jsonl` via `scripts/observe.py` (or they emit JSON that observe records). The model does not mint observation ids.
2. Class-fit: owner/state witness for IDOR/BOLA; execution witness for XSS (`scripts/xss_oracle.py`); baseline/anomalous/control for injection (`scripts/injection_oracle.py`); persisted readback for mass-assignment / write-IDOR (existing write-tamper / clean-room).
3. `scripts/promote.py` rejects claims with no hunt OBS **or** no distinct replay OBS. Critic input is claim + both observations — not the Hunter essay.
4. Standalone SQLi, stored XSS, SSRF, SSTI stay queue-eligible when a sink/control is grounded. Two actors are required for authz, not for those classes.

## Read order when answering about scope

1. Latest operator explicit order (wins methodology conflicts)
2. `raw/` program dump
3. `SCOPE.out.md` (out wins ties unless operator named that asset)
4. `SCOPE.in.md`
5. `RULES.md` (defaults only)
6. Parsed summaries last

## Load references on demand

- Ingest and files — `references/ingest.md`
- Lies and confidence — `references/anti-hallucination.md`
- Session compaction — `references/session-state.md`
- Roles — `references/roles.md`
- Hunt loop — `references/methodology.md`
- Product first — `references/product-brain.md`
- Queue order and Step 2 promotion — `references/ev-scoring.md` plus `references/queue.md`
- Ungrounded ideas — `references/grounding.md`
- Two-actor truth — `references/auth-prereq.md`
- Blind tests — `references/oob-blind.md`
- Refute list — `references/critic.md`
- 429/WAF — `references/waf-limits.md`
- Duplicate intel — `references/intel.md`
- Operator vs law — `references/scope-and-operator.md`
- Report bar — `references/report-quality.md`
- Host and native brain — `references/modes.md`
- Two-step engine — `references/two-step.md`
- Chains and graph — `references/chains.md`
- Host tools — `references/host-tools.md`
- Taint / dataflow — `references/taint.md`
- Autonomy / self-heal — `references/autonomy.md`
- Toolchain — `references/toolchain.md`
- GraphQL — `references/graphql.md`
- Pacing — `references/pacing.md`
- Logic joints — `references/logic-joints.md`
- Triager gate — `references/triager-gate.md`
- Prior hunts — `references/program-history.md`
- Recon lenses — `references/recon-lenses.md`
- White-box optional — `references/whitebox.md`
- Auth flow notes — `references/auth-flow.md`
- Black vs white surface — `references/modes-surface.md`
- Proof levels and title cap — `references/proof-levels.md`

Templates — `assets/session-card.md`, `assets/hypothesis-card.md`, `assets/report-template.md`, `assets/engagement-skeleton.md`, `assets/INSTALL-TOOLS.md`, `assets/wave-hunter-card.md`, `assets/replay-validator-card.md`.
