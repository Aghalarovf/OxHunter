# Intel

Intel lowers duplicate risk and finds dead routes. It does not confirm bugs.

## Sources (only if in-scope or operator-provided)

- program disclosed reports / hacktivity summaries the operator pastes or that tools fetch from the program pages
- changelog, status page, release notes
- Wayback or archived JS the operator wants used
- GitHub org paths already in scope or pasted
- mobile package names listed in assets, as pointers to the same API

Do not dox employees. Do not scrape out-of-scope third-party tenants.

## INTEL.md row

```
id:
source:
date:
summary:
maps_to_asset:
duplicate_risk_hint:
follow_up:
```

## Mandatory Step 1 pass

One Intel pass before commodity hunting. Write results even if empty.

1. Program disclosed / hacktivity for this asset family
2. Changelog, status page, release notes
3. Wayback or archived JS if in-scope or operator-approved
4. GitHub org paths already in scope
5. Old route names → `HISTORY.md`

Then set on each INTEL row: `pays | paid-already | id-format-changed | unknown`.
Recompute EV `duplicate_risk` after this pass. Do not skip Intel because recon tools were quiet.

## Use

Hunter reads intel before commodity classes.
Critic uses intel for kill-list item 10.
EV duplicate_risk rises when a sibling is already disclosed on the same route family.
