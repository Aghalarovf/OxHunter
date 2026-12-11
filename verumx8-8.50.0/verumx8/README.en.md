# VerumX8

Terminal skill for web/API bug bounty (Claude Code, Codex, Grok CLI, Cursor). Version 8.24.0. Hunter thinking first — joints, leaked fields, one next hop. Operator-named target starts the hunt; no authorization-document theater.

You install tools **once**. The skill does not halt a hunt to audit from zero.

## 1. Where binaries go

Install Go, then binaries land here:

```text
$HOME/go/bin
```

Put that on PATH (once):

```bash
echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.bashrc
source ~/.bashrc
# zsh:
# echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.zshrc && source ~/.zshrc
```

Check:

```bash
echo "$PATH" | tr ':' '\n' | grep go/bin
command -v subfinder
```

Do **not** put tools inside the `verumx8/` skill folder. Skill = rules. `$HOME/go/bin` = tools.

## 2. Install tools (you run this, not the model)

Base:

```bash
sudo apt-get update
sudo apt-get install -y curl jq git python3 python3-pip
```

Go: https://go.dev/doc/install

Recon + OOB:

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
```

Optional:

```bash
go install -v github.com/ffuf/ffuf/v2@latest
pip3 install playwright && python3 -m playwright install chromium
```

Optional proxy: Burp/ZAP on `127.0.0.1:8080`.

Same commands live in `assets/INSTALL-TOOLS.md`.

## 3. Attach the skill

Copy the `verumx8/` folder into the project or the agent’s skill path.
Workspace engagements: `<project>/engagements/<slug>/`.

Start the session model you want (that model is the brain). Then: `verumx8 start` and paste the program page.

## 4. What the skill does on attach

One **fast** PATH check (`scripts/check-tools.sh`, `command -v` only). A few seconds.

- Prints which tools are OK / missing
- Writes one line into `SESSION.md`
- **Continues the hunt either way**
- Does not re-install, does not deep-audit, does not stop

If you already ran the check this session, it skips.

## 5. Skill helpers (already in this folder)

Hunt loop (every turn):

```bash
python3 scripts/discover_surface.py --base 'https://in-scope.example' --cookie "$SESSION" --engagement engagements/slug
python3 scripts/ffuf_recon.py --base 'https://in-scope.example' --cookie "$SESSION" --engagement engagements/slug
python3 scripts/harvest_surface.py traffic.har --engagement engagements/slug
python3 scripts/next_action.py --engagement engagements/slug
python3 scripts/observe.py --engagement engagements/slug --from-json obs.json
python3 scripts/promote.py --engagement engagements/slug --claim-json claim.json
```

Joint-triggered (only when PRODUCT/harvest shows the joint or a grounded sink):

```bash
python3 scripts/js-extract.py app.js
python3 scripts/recon-compact.py urls.txt
python3 scripts/endpoint-probe.py --base 'https://in-scope.example'
python3 scripts/browser-sensor.py --url 'https://in-scope.example/app' --cookie "$SESSION"
python3 scripts/diff-test.py --url 'https://in-scope.example/api/x' --cookie-a "$A" --cookie-b "$B" --unauth --rpm 60
python3 scripts/auth-matrix.py --routes routes.txt --cookie-a "$A" --cookie-b "$B" --id-a "101" --output-matrix MATRIX.md --min-delay 0.1
python3 scripts/batch_probe.py --url 'https://in-scope.example/api/user/101' --id-a "101" --id-b "102" --cookie-a "$A" --cookie-b "$B"
python3 scripts/write-tamper.py --mode write-idor --url 'https://in-scope.example/api/projects/{id}' --method PUT --id-a "101" --id-b "102" --bearer-a "$A" --bearer-b "$B"
python3 scripts/clean-room-verify.py --url 'https://in-scope.example/api/user/101' --cookie-a "$A" --cookie-b "$B" --id-a "101" --id-b "102"
python3 scripts/xss_oracle.py --marker vx8m --from-report xss-report.json
python3 scripts/injection_oracle.py --url 'https://in-scope.example/search' --param q --baseline apple --payload "'" --control banana
python3 scripts/poc-export.py engagements/slug/FINDINGS.md -o engagements/slug/REPORTS/poc.sh
```

## 6. Operator vs model

You: install tools once, CAPTCHA/MFA, create test accounts, paste sessions, confirm submit.
Model: everything else in-scope.
