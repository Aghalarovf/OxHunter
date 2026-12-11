# WAF, rate limit, environment

## Signals

- 429, 403 with challenge body, captcha, turnstile, identical generic block pages
- These are `UNTESTABLE` or `BLOCKED-ENV` for that route family
- They are not “patched” and not “class absent”

## Behavior

Step 1: first slow that family (`references/pacing.md`). Park only after repeated identical block pages. Keep hunting other assets. Do not halt the program.
Step 2: do not retry a parked family just to inflate coverage.
Do not increase volume into a DoS. No-DoS / no spam-flood is a hard refuse. Focused operator-ordered scans are allowed even when program text defaults forbid automation — journal `OPERATOR-OVERRIDE`.

## What a terminal host still may not promise

Unless this host actually has the tool and it ran:

- Burp Intruder style races
- durable public OOB listeners
- MFA browser login completed with no operator
- mass content discovery against a WAF

Record the limit in `BLOCKED.md`. Keep grounding from JS/schema. Do not invent those capabilities.

A WAF encoding retry is not a finding. Only the class oracle (IDOR, XSS execution, SQLi differential) may confirm. Do not report “WAF bypass”.

## Resume

When the operator supplies a captured challenge-free response or a new session, unpark the family in `JOURNAL.md`.
