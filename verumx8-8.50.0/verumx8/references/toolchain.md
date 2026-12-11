# Toolchain

Operator installs tools once. README.md is the human guide. Binaries live in `$HOME/go/bin` on PATH, not inside this skill folder.

## Fast check only

On first `verumx8 start` **in this session**, if `SESSION.md` has no `TOOLCHAIN:` line, run:

```bash
bash scripts/check-tools.sh
```

That script is a **presence** check: `command -v` for binaries, optional `python3 -c "import playwright"` and a loopback TCP probe on `:8080`. It is not a version/health audit and not a pentest. No install.

Write one line: `TOOLCHAIN: ok=... missing=...`

Then hunt. Never stop boot because an optional tool is missing.
Never re-run the check every message.
Never “audit from zero”.

If curl itself is missing, mention README once and still ingest/parse; live HTTP can wait.

## Using tools

OK on PATH → use on in-scope assets, no ask.
Missing → that helper is skipped, class may be `BLOCKED-PREREQ`, other work continues.
Point at README.md only when the operator asks how to install.

## Hunt loop helpers (always)

- `python3 scripts/next_action.py --engagement engagements/<slug>` — exactly one next hop
- `python3 scripts/harvest_surface.py traffic.har --engagement engagements/<slug>` — instance routes + owned ids
- `python3 scripts/observe.py --engagement engagements/<slug> --from-json obs.json`
- `python3 scripts/promote.py --engagement engagements/<slug> --claim-json claim.json`

## Joint-triggered helpers (not a Step 1 catalog)

Fire only when PRODUCT/harvest shows a matching joint or grounded sink:

- mapping: `js-extract.py`, `recon-compact.py`, `endpoint-probe.py`, `browser-sensor.py`
- authz: `diff-test.py`, `write-tamper.py`, `auth-matrix.py`, `batch_probe.py`, `clean-room-verify.py`
- jwt / protocol / race / auth-lifecycle — only with a matching joint
- `xss_oracle.py` / `injection_oracle.py` — only with a grounded sink
- `oob-helper.sh`, `poc-export.py` as needed in Step 2
