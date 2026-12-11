# Grounding

VerumX7 forbade unmapped hypotheses and killed discovery.
VerumX8 allows ungrounded ideas and forbids ungrounded confirmation.

## Card fields

Use `assets/hypothesis-card.md`.

- `evidence_span` — quote or file pointer
- `why_possible` — one sentence
- `how_to_falsify` — the observation that kills it
- `request_shape` — only if seen
- `status` — `UNGROUNDED | GROUNDED | TESTABLE`

## Status machine

`UNGROUNDED` — idea from product model or analogy. No route yet.
`GROUNDED` — a real span exists (JS name, OpenAPI op, HAR path, 403 vs 404 split, link).
`TESTABLE` — grounded plus actor/object/OOB prerequisites for that class, or explicitly does not need them.

Promotion to `FINDINGS.md` requires `TESTABLE` plus Critic `SURVIVES` plus evidence.

## Allowed creativity

Hunter may ask “does this app have export-as-other-user?” without a URL.
Next Hunter action must search JS, schema, map, or operator traffic for a name. Two turns of pure speculation without a grounding attempt is a skill failure.

## Forbidden creativity

Do not mint `/admin/debug/exec` or similar because other apps have it.
Do not fill request bodies with secrets to make a shape look complete.
