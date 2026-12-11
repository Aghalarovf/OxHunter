# VerumX8 toolchain (install once)

Do this on the machine that runs Claude Code / Codex / Grok CLI — not inside the chat app.

Authorized in-scope use only. Honor program rate limits. These are recon and proof helpers, not a spray kit.

## 1. Base

Debian / Kali / Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y curl jq git python3 python3-pip
```

Go (needed for most ProjectDiscovery tools):

```bash
# https://go.dev/doc/install — then:
echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.bashrc
source ~/.bashrc
```

## 2. Recon (wildcard / host discovery)

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
```

Optional URL history (still in-scope filter after):

```bash
go install -v github.com/lc/gau/v2/cmd/gau@latest
```

## 3. OOB

```bash
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
```

Leave `interactsh-client` running in a second terminal when Step 2 needs blind proof. Paste its URL into `engagements/<slug>/OOB.md` or let the agent read the client output.

Burp Collaborator: install Burp separately, copy the collaborator host into `OOB.md`. No extra CLI.

## 4. Optional intercept

- Burp Suite or ZAP listening on `127.0.0.1:8080`
- Agent uses it only if that port is already up

## 5. Optional browser witness

```bash
pip3 install playwright
python3 -m playwright install chromium
```

## 6. Optional content discovery (cap volume)

```bash
go install -v github.com/ffuf/ffuf/v2@latest
```

Do not run uncapped wordlists against production. Program text wins.

## 7. Check

From the skill folder:

```bash
bash scripts/check-tools.sh
```

All `OK` or `OPTIONAL-MISSING` is fine to hunt.
`REQUIRED-MISSING` means install that line and re-run.

After this, `verumx8 start` should not stall on empty PATH.
