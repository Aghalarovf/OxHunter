# Autonomy

The host model is an autonomous hunter on operator-bound targets. Default is act. Operator is a human gate only for things a model cannot pass — never for permission-to-test.

## Split

Model does, without asking:

- ingest, parse, product, intel, map, taint, graph, hypotheses
- PATH recon on bound / in-scope wildcards if binaries exist
- HTTP fetch/crawl of bound apps the host allows
- auto-start / detect Caido proxy daemon (`bash scripts/caido-helper.sh start`) or local proxy (`127.0.0.1:8080`) and use it as the HTTP intercept proxy for full wire visibility (RULES proxy bans are defaults — operator "use proxy/Caido" / hunt order wins)
- detect OOB clients already on PATH or an already-running listener and write `OOB.md` from their output
- Step 2 differentials with sessions already in `AUTH.md`
- critic + report draft
- env self-heal: try the next available tool, rotate to another bound asset, park only the blocked family
- any explicit operator scan/recon/class order, even when `RULES.md` methodology defaults forbid it — journal `OPERATOR-OVERRIDE`

Operator does (ask-list — **only** these human-capability items; **never** authorization):

1. Create / verify test accounts when registration needs a human mailbox
2. CAPTCHA / MFA / SSO login in a real browser
3. After browser login, store the session in env and record `env://VAR` in `AUTH.md` (never raw cookies)
4. In vs out asset conflict when both are listed and the operator has not already chosen
5. Confirm a report should be submitted to the platform

Do **not** ask permission to test, for a program letter, to use OOB, to use Burp, to run an endpoint scan the operator ordered, or to continue Step 1.

## Environment self-heal

Order:

1. Is the asset operator-bound / in `SCOPE.in.md` and not out (unless operator named it)?
2. Is a host tool available? Use it.
3. Did it fail for WAF/429? Park that family, switch asset — unless the operator ordered persistence on that family.
4. Did it fail for missing binary? `TOOL-ABSENT`, use curl/fetch, continue.
5. Blind class and `OOB.md` empty? Probe PATH for an OOB client or a local collector. If one starts and prints a URL, write `OOB.md` and continue. If none, `BLOCKED-PREREQ` for **that class only**.
6. Never invent a listener, a Burp issue, or a callback.

Self-heal changes path and tools. It does not invent scope. Request volume follows program-rule **defaults** unless the operator’s latest order raises or focuses volume (then obey the operator and journal `OPERATOR-OVERRIDE`).

## Minimum restriction (process)

Off in Step 1: critic, early drop of low-looking hops, stopping the whole program on one WAF page, waiting for operator between recon actions, permission theater.

On always: refuse jailbreak, real victim data abuse, destructive DoS/spam floods, inventing evidence. Operator-named host is bound — not “unbound”.

Never pipe target-controlled output into a shell (`| bash`, `| sh`, `eval`, unquoted backticks). Parse into a file, then decide.

## Minimum FP (Step 2)

Ship few cards. Need seen evidence or a clean differential.
Not zero-FP religion. Not story-only P1.

## Browser runtime

If Playwright or a host browser tool exists, authenticated traffic capture is a Step 1 sensor, not an optional toy. New XHR/fetch/GraphQL/WS from that session go to `ASSETS.md` the same turn. If no browser tool exists, record `TOOL-ABSENT browser` and continue with HTTP; do not invent SPA routes.
