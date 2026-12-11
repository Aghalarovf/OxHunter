# Pacing

Not a bypass pack. Volume follows program-rule **defaults** unless the operator’s latest order sets a different scan intensity — then obey the operator and journal `OPERATOR-OVERRIDE`.

On first 429/403-challenge:

1. Slow that family (1–3s jitter). Retry a few times only.
2. If still identical block pages, park the family (`BLOCKED-ENV`), hunt other assets — unless the operator ordered persistence on that family.
3. Do not raise parallelism only to “get through” a WAF (that is DoS-shaped). Focused operator-ordered endpoint scan is not the same as WAF flood.
4. Cloudflare/Turnstile interactive pages are operator/browser work, not terminal spray.

403 that is an application deny (JSON `forbidden`) is evidence, not a WAF park.
