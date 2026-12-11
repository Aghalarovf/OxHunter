# Auth flow notes

Keep secrets out of markdown. Point at `env://` or “operator browser”.

`AUTH.md` may include a short live flow:

```
login_url:
success: url contains /dashboard | element ...
actors:
  - id: A
    role: user
    how: cookie
```

Natural-language steps the host can follow in a browser tool if present:

1. open login
2. fill actor fields
3. wait for success URL
4. save session handle, not raw password

TOTP/mailbox stay operator gates unless the host already has that secret in env and program rules allow it.

Avoid/focus URL paths from `RULES.md` are defaults; an explicit operator path/class order wins (journal `OPERATOR-OVERRIDE`).

Before an authenticated card, re-check the success condition. Dead session is not a negative finding.

Leaked OAuth client material: protocol-test `redirect_uri` / PKCE on an operator-owned redirect. That is not credential abuse. Real-user token replay is.
