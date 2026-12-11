# Report quality

Generate reports only from `FINDINGS.md` rows with Critic `SURVIVES`.
Then pass `references/triager-gate.md`.

## Minimum body

Use `assets/report-template.md`.

Must contain:

- title that states impact, not only the class name
- asset and scope pointer
- actors
- step-by-step that a triager can follow
- request A and request B (or request vs unauth) as text the operator actually captured
- the difference that proves the bug
- impact in product language (whose data, which action)
- out — how you stopped (own test object, no dump)
- remediation
- duplicate note from intel if any

## Forbidden report moves

- hash-only “PoC” with no replayable request
- Critical on self-XSS
- CVSS invented without stating it is an estimate
- attaching secrets in full
- listing unverified hypotheses as findings

## Severity

Map to the program table first (`BOUNTY.md`) using that platform’s words (HackerOne / Bugcrowd VRT / Intigriti / YesWeHack).
Do not invent a standalone CVSS as the title severity.
CVSS, if present, is labeled `estimate` unless the operator supplies a vector they accept.

Second pass never **raises** severity. It may cut a title that the evidence does not carry.
A chain takes the impact of the last **proved** hop only.

Banned filler in impact: could / may / potentially / theoretical. State who did what to whom on disk.

## Language

Match the program’s language if the operator asks. Default report English (triage), operator chat Azerbaijani unless they switched.
