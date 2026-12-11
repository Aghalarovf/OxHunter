# Anti-hallucination

## Source rule

A fact needs one of:

- a span in `raw/`
- a structured engagement file **that cites a tool-written observation id or raw/** (model prose in JOURNAL is not a fact)
- tool output from this turn (then record it with `scripts/observe.py`)

`CONFIRMED` additionally requires `scripts/promote.py` `SURVIVES` citing that observation id.

Otherwise the label is `UNKNOWN`.

Forbidden without source:

- endpoints, parameters, headers
- status codes, response snippets
- tokens, cookies, secrets
- CVE IDs, CVSS numbers
- “I sent the request”
- “OOB fired”
- “this is P1”

## Labels

| Label | Meaning |
|---|---|
| CONFIRMED | Critic `SURVIVES` plus a tool-written observation id |
| LIKELY | Strong grounded signal, no full proof pack |
| HYPOTHESIS | Plausible, not proved |
| UNKNOWN | Missing information |
| BLOCKED-PREREQ | Class cannot be tested (auth, OOB, object id) |
| UNTESTABLE | WAF, captcha, 429 loop, missing env |
| BLOCKED-ENV | Sandbox/tool/WAF environment stop (not “not vulnerable”) |
| TOOL-ABSENT | Helper missing; continue with curl/fetch |

Do not store `CONFIRMED` in `HYPOTHESES.md`. Only `FINDINGS.md` after Critic.

## Code vs production

“This pattern in JS looks dangerous” is `HYPOTHESIS`.
“This endpoint is exploitable in production” needs a witnessed differential.

## Invented coverage

Do not claim a class was tested because the methodology lists it. Testing requires a hypothesis card plus an outcome in `JOURNAL.md` or evidence notes.
