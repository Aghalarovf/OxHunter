# Step 2 queue

Analysis writes the queue. Proof only consumes it.

Before Step 2, write `QUEUE.md` rows. One row per card:

```
id: H-021
lens: horizontal | vertical | context
prereq: actors / object ids
graph_nodes: [N-10, N-14]
taint: T-014 SEEN | GUESSED
expected_proof: what Step 2 must show
impact_sentence: who can do what to whom
ev:
status: queued | proving | survived | weak | parked
```

## Promotion (Step 1 → queue)

A hypothesis enters `QUEUE.md` only if all of these hold:

1. At least one node exists in `GRAPH.md` (or `ASSETS.md` with a raw span).
2. Taint is `SEEN`, or `GUESSED` and bound to a named product joint.
3. A class-fit falsifier is planned: actor differential for IDOR/BOLA/BFLA; execution witness for XSS; owned-marker OOB for blind; state readback for logic; unauth vs auth only when the class is authz.
4. EV is among the live high cards, or `chain_bonus` lifts it.
5. `impact_sentence` is filled — not a CVE name.

Do **not** promote:

- single-hop commodity with no joint **and** no class-fit oracle plan
- “looks like XSS/SQLi” with no sink node
- P1 title with no evidence plan
- cards whose only support is chat memory

## Step 2 rules

- Prove queue rows in EV order.
- Do not invent new P1 titles off-queue.
- New ideas go back to Step 1 / `HYPOTHESES.md`.
- Empty high-EV queue = no new FINDINGS this pass, **not hunt-complete and not “app is safe”**. Return to Step 1 coverage gaps (`next_action` kind `coverage-gap` / `harvested-id-hop`).
- `GUESSED` never-seen taint cannot become CONFIRMED.

Standalone SQLi, stored XSS, SSRF, SSTI, file read, command injection, and auth bypass stay queue-eligible when a sink/control is grounded and a class-fit oracle exists. Product-joint is priority, not a veto. Two actors are required for authz cards, not for those classes.

Step 2 confirmation still needs `scripts/observe.py` + `scripts/promote.py` (observation id + class-fit). XSS uses `xss_oracle.py`; injection uses `injection_oracle.py`.
