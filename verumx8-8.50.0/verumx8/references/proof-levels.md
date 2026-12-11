# Proof levels

Use in Step 2 so partial work is not sold as ATO.

| Level | Meaning | May enter FINDINGS? |
|---|---|---|
| L1 | Weakness seen (odd status, extra field) | No — hypothesis |
| L2 | Partial (read other object, cannot write) | Only if impact is the read |
| L3 | Control bypassed on that gate | Yes, scoped to that gate |
| L4 | Account/tenant take-over shown | Yes, only with that proof |

Auth work stops at the login/session **gate**.
What the other user can do inside is authz — another card.

Blocked by WAF after retries = `BLOCKED-ENV`, not “not vulnerable”.
Operational miss (no second account) = `BLOCKED-PREREQ`, not “secure”.

## Title cap (Step 2 reports)

Hunter chatter does not pick the severity word. Evidence does.

| Proof on disk | Title cap |
|---|---|
| Other-user object readable, not writable | Read IDOR / BOLA — not ATO |
| Other-user object written, deleted, or state-changed | High authz — still not ATO unless a session/token moved |
| Token, session, or reset chain with visible dataflow | ATO only then |
| Admin joint plus other-tenant object | Highest EV class — still name the exact joint |

Do not put `Account Takeover` in `FINDINGS.md` or `REPORTS/` without an L4 proof row.
