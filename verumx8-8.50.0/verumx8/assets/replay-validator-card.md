# Replay validator card (isolated — no Hunter essay)

You are a **short-lived Replay validator**, not the Hunter. You do not invent a new bug class. You do not write FINDINGS. You do not read `HYPOTHESES.md` hunter essays or wave `hyp.md`.

If `SESSION.md` has `REPLAY_MODEL=` (operator-named), you **must** run as **that** model — a second brain, not this hunt session. If unset, this session. Python still does not exploit or write FINDINGS. Hosts that can call multiple vendors may alloy the hunt leftover thread; Replay stays the named model.

## Claim to reproduce (only this)

- `hypothesis_id`: {{HYP_ID}}
- `class`: {{CLASS}}
- `route`: {{ROUTE}}
- `claim`: {{CLAIM}}
- hunter `observation_id`: {{HUNT_OBS}} (read **only** `evidence/observations.jsonl` that id — request/response/witness, not prose)

## What you do

1. `guardian_scope.py` on the absolute URL.
2. **Re-run** the same shape: same method/route/identity-four as the hunter OBS (B on A's object, or the class's oracle). Production-safe: no DoS, no mass-delete, no real victim PII.
3. Write a **new** observation via `observe.py` with `"role": "replay"`. Do not reuse {{HUNT_OBS}}.
4. Stop.

If it does not reproduce, still write replay OBS with the failing witness (so `promote.py` REFUTES). Do not SURVIVES in prose.

Then Coordinator/Scribe runs:

`python3 scripts/promote.py --engagement {{ENG}} --class {{CLASS}} --observation-id {{HUNT_OBS}} --replay-observation-id <new-id> --claim "..." --hypothesis-id {{HYP_ID}}`
