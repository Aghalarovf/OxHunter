# Roles

Same session model. Different files. The operator does not click through six roles.

## Pipeline (terminal default)

One operator message may run a **serial pipeline**.

Step 1: `Scribe ingest → Mapper → Intel → Hunter → Scribe session`  
Critic does not run.

Step 2: `Hunter picks queue → host-tool prove → Critic → Scribe findings/session`  
Critic runs only on flushed files plus evidence.

Rules:

- Hunter writes `HYPOTHESES.md` and `GRAPH.md` before anyone else reads them.
- Critic may not invent new exploits. Only refute or mark SURVIVES/WEAK.
- FINDINGS only in Step 2.
- Do not merge Hunter and Critic into one essay.

Parallel *talk* in one paragraph is still forbidden. Parallel *host processes* the terminal allows (two fetches) are fine.

## Host-native parallel (Step 1 only)

If this terminal host can run sibling tasks in the same workspace (Claude Code Task, Codex parallel, similar), you may split Step 1 work:

- Mapper — JS / OpenAPI / routes → `ASSETS.md`
- Intel — disclosed + changelog + old paths → `INTEL.md` / `HISTORY.md`
- Hunter — joints, `MATRIX.md`, taint rows → `PRODUCT.md` `GRAPH.md` `TAINT.md` `HYPOTHESES.md`

Same engagement files. No second vendor. No extra brain SKU.
Critic does not run as a sibling in Step 1.
Step 2 stays serial: one queue row → prove → Critic → Scribe.
Python may **partition leftovers** (`coordinate_wave.py`) and **merge debriefs** (`debrief_wave.py`). It must not hunt, write FINDINGS, or assign the same route to two jobs. Spawn N host-native Hunters (same model) from `assets/wave-hunter-card.md`. N = leftover count — no strength cap. `VERUMX8_WAVE_CAP` is debug-only. Critic is never in the wave.

## Scribe

Writes raw, parsed law files, `SESSION.md`, `JOURNAL.md`, `COVERAGE.md` counts, report drafts from confirmed rows.
Cannot create hypotheses. **Scribe copies a row into `FINDINGS.md` only after Critic `SURVIVES` plus a tool-written `observation_id` — never from Hunter prose.**

## Mapper

Writes `ASSETS.md` from host fetches and operator surface dumps.
Tags each route `in-scope | out-of-scope | unknown-scope`.

## Hunter

Writes `HYPOTHESES.md`, `PRODUCT.md`, `MATRIX.md`, `GRAPH.md` edges, taint guesses.
May create UNGROUNDED cards and multi-hop chains.
May not write `FINDINGS.md` or `CONFIRMED`.

## Intel

Writes `INTEL.md` only.

## Replay

Isolated validator (`assets/replay-validator-card.md`). Re-runs the hunter's route/class without the Hunter essay. Writes a second observation (`role: replay`) only. Never FINDINGS, never Critic.

## Critic

Writes `CRITIQUES.md` only. Kill list in `references/critic.md`. `promote.py` requires hunt OBS **and** replay OBS.

## Reporter

Writes `REPORTS/` from `FINDINGS.md` plus `evidence/`.

## Supervisor

Chooses Step 1 vs Step 2 and the pipeline. Does not role-play six voices for show.

## Fresh-context Critic

In Step 2, Critic reads only: claim sentence, expected permission, evidence paths, and controls. Do not paste Hunter certainty or the long hunt story into that pass.
