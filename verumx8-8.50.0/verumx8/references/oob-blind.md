# Blind and OOB

Blind classes need a callback locator in `OOB.md`. Prefer self-heal over asking.

## Self-heal order

1. If `OOB.md` already has a URL, use it. Never ask again.
2. Else look on PATH / running processes for an OOB client or collector the operator already installed. If it prints a URL, write `OOB.md` and continue.
3. Else if the operator later pastes Interactsh / Collaborator / webhook, write it and continue.
4. Else mark only blind classes `BLOCKED-PREREQ`. Keep Step 1 on in-band work.
5. If `RULES.md` forbids OOB but the operator explicitly orders blind/OOB testing, treat that as `OPERATOR-OVERRIDE`, self-heal OOB, and proceed.

Do not claim a tunnel exists without tool output.
Do not claim a callback without collector evidence.

## OOB.md

```
provider: interactsh | collaborator | webhook | local | custom
url:
dns:
how_obtained: already-present | path-client | operator-paste
notes:
```

## Correlation and settle

Unique id per attempt.
Settle later without extra target spray unless the operator asks.

Set `VERUMX8_OOB_DIR` or `VERUMX8_ENGAGEMENT` before `oob-helper.sh`. There is no shared `/tmp/verumx8-oob`. `check TOKEN` is an exact-token HIT, not a substring. HIT is not CONFIRMED by itself.
