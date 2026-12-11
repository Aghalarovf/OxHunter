# Host tools

Use the terminal host. Prefer real binaries when they already exist.

## Discovery order in Step 1

1. Check PATH (and only then a folder the operator named, e.g. their own `tools/`).
2. If a recon binary exists, use it on **in-scope wildcards / assets** from `SCOPE.in.md`.
3. If it does not exist, use curl/fetch and continue. Log `TOOL-ABSENT: name`.
4. Never halt Step 1 because a brand-name scanner is missing.
5. Never require a hardcoded `/root/tools` path. That path is this operator’s Kali, not every host.

Examples of “use if present”: DNS/HTTP enumeration on bound / in-scope `*.target`, HTML/JS crawl of bound apps, schema fetch. Program text caps volume **by default**; an explicit operator scan/recon order overrides that default (journal `OPERATOR-OVERRIDE`).

## Step 1 / Step 2 tools

Every hunt turn: `python3 scripts/next_action.py --engagement <dir>` and do that one row.

Authenticated mapping: after login, `python3 scripts/discover_surface.py --base <origin> --cookie ... --engagement <dir>` then `python3 scripts/ffuf_recon.py --base <origin> --cookie ... --engagement <dir>` (ffuf if on PATH). Then `harvest_surface.py` / `js-extract.py`. Hits in `hunt-state.ffuf_hits` are next-action `recon-hit`s — not a jwt/protocol/race sweep.

Step 2:

- planned SAFE request
- `scripts/observe.py` writes the observation; `scripts/promote.py` is the critic gate
- redacted evidence on disk
- two-actor session swap from `AUTH.md` only
- replay once
- OOB self-heal per `references/oob-blind.md`
- XSS sink → `xss_oracle.py`; injection sink → `injection_oracle.py`
- Caido: start via `bash scripts/caido-helper.sh start` **when a proxy is wanted**. Helpers auto-detect `127.0.0.1:8080`. Operator hunt / "use Burp/Caido" beats a RULES proxy ban. Do not auto-start Caido as a hunt blocker.

## Still forbidden

- hosts the operator never named and that are not bound in this engagement
- destructive DoS / mass-delete production / spam floods
- another vendor model as a worker, **except** operator-named Replay/Critic (`SESSION.md` `REPLAY_MODEL=`)
- inventing tool output

Program “no automated scanning” is a **default**, not a hard refuse, when the operator explicitly orders endpoint/content/recon scan — run that order fully on bound assets.

Any `diff-test.py` call sets `--allow-host` from `SCOPE.in.md` (or `VERUMX8_ALLOW_HOSTS`). Raw `curl` to a host not on that list is out of process. Redirects that leave the allow list are blocked by the helper; do not “fix” that by dropping the flag.
