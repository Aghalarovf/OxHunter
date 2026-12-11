# Triager gate

Run in Step 2 before `REPORTS/`. BanKai-style rejection patterns, stripped to rules.

## Often dead on arrival

Do not submit as standalone P1/Critical:

- self-XSS with no other user
- open redirect with no token/OAuth joint
- CSRF on logout
- missing headers only
- login rate-limit missing only
- username enum only
- CMS version only
- public-by-design data
- dependency CVE with no reachable use
- theoretical with no replay

## Downgrade unless proven

- XSS only in an already-admin panel
- SSRF that only hits the public internet
- IDOR on a non-sensitive self-shaped object
- CSRF on a low-impact action

## Universal red flags

- severity text bigger than the proof
- PoC needs an admin session the program handed you
- only your own object
- placeholders and no captured request
- no extracted record / action
- class excluded in `RULES.md`
- same route disclosed in `INTEL.md`

## Sentence that must exist

`This is not <expected reject> because: <evidence span>.`

Example shape: not self-only IDOR because request B (cookie B) reads object A (id in evidence file).

Platform severity table in `BOUNTY.md` beats homemade CVSS.
