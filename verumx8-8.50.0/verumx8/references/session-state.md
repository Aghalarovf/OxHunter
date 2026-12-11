# Session state

`SESSION.md` is the only hot card. Cap at **60 lines** (one number). Older moves go to `JOURNAL.md`. Route lists live in `ASSETS.md` and `GRAPH.md`, never in the hot card.

## Must include

- slug, platform, program handle
- phase
- in-scope one-liners (file pointers, not a second scope database)
- out-of-scope one-liners
- current role
- coverage triple (mapped / deep / unknown)
- matrix untested count
- queue size in Step 2
- top 5 hypotheses by EV
- confirmed count
- blockers
- next 1 action (`NEXT1:` from `scripts/next_action.py`)

## Compaction

When the card would grow:

1. Move executed actions to `JOURNAL.md`
2. Keep only live hypotheses IDs
3. Re-read `SCOPE.*.md` instead of embedding full tables

## Read-before-claim

Before answering “is X in scope?”, “what did we find?”, “what is next?”:

1. Read `SESSION.md`
2. Read the specific source file (`SCOPE.*`, `FINDINGS.md`, `HYPOTHESES.md`)
3. Ignore chat memory if it conflicts

## Cross-session resume

On a new chat, look for `engagements/`. If several exist, list slugs and resume the named one. Do not invent a new engagement when files already exist.

## Token economy & context budgeting

To prevent Context Window Burnout and "Lost in the Middle" degradation during long-running hunts:

1. **Selective Ingestion**: Never paste entire raw dumps (HAR files, 5MB JS bundles, full OpenAPI specs) into the prompt context. Always run `python3 scripts/recon-compact.py` or `python3 scripts/js-extract.py` and inspect only the emitted structural shapes.
2. **Context Isolation for Critic**: When invoking the Critic pass in Step 2, provide strictly the target hypothesis card, the raw wire evidence snippet from `evidence/` (or `diff-test.py` JSON output), and the negative control. Do NOT pipe the Hunter's speculative reasoning or prior conversation narrative into the Critic.
3. **Strict Size Ceilings**:
   - `SESSION.md`: Hard cap of 60 lines.
   - `JOURNAL.md`: Append-only, never read entirely at once; read only `tail -n 30`.
   - `HYPOTHESES.md`: Maintain index table at top, archive dead/refuted cards to `BLOCKED.md` or a graveyard section.

