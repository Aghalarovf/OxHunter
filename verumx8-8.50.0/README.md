# VerumX8 — istifadə təlimatı (Azərbaycan)

Versiya **8.50.0**. Terminal skill: icazəli web/API bug bounty (HackerOne, Bugcrowd, YesWeHack, Intigriti, öz proqramın).

**Beyin = söhbətdəki AI** (Grok, Claude, GPT…). Skriptlər ovlamır: skip-i bağlayır, sübutu qapılayır, Burp/Caido history oxuyur. FINDINGS-i Python yazmır.

Yalnız **icazəli** hədəf. Operatorun verdiyi host = ov icazəsi.

İngilis qısa bələdçi: `README.en.md`. Alət siyahısı: `assets/INSTALL-TOOLS.md`.

---

## 1. Bu qovluğu hara qoymaq

Zip-dən çıxar:

```bash
unzip verumx8-8.50.0.zip
cd verumx8
```

**Grok CLI / Grok Build**

```bash
mkdir -p ~/.grok/skills
rm -rf ~/.grok/skills/verumx8
cp -a . ~/.grok/skills/verumx8
# və ya symlink:
# ln -sfn "$(pwd)" ~/.grok/skills/verumx8
```

Yeni söhbət aç, `verumx8` / `/verumx8` de.

**Claude Code / Cursor / Codex:** skill qovluğunu layihəyə və ya agentin skills path-ə kopyala. Engagement-lər: `engagements/<slug>/` (adətən workspace-də).

Alətləri **skill qovluğunun içinə** quraşdırma. Binarlar: `$HOME/go/bin` və sistem PATH.

---

## 2. Alətləri bir dəfə quraşdır (Debian / Ubuntu / Kali)

### 2.1 Baza

```bash
sudo apt-get update
sudo apt-get install -y curl jq git python3 python3-pip python3-venv
```

### 2.2 Go (ProjectDiscovery və ffuf üçün)

https://go.dev/doc/install — rəsmi `.tar.gz`, sonra:

```bash
echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.bashrc
source ~/.bashrc
go version
```

### 2.3 Recon / OOB (tövsiyə)

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
go install -v github.com/ffuf/ffuf/v2@latest
```

### 2.4 Python (skill skriptləri + optional browser)

```bash
pip3 install --user playwright
python3 -m playwright install chromium
# optional:
# pip3 install --user playwright-stealth
```

### 2.5 Optional: sqlmap (yalnız grounded param, host-wide catalog yox)

```bash
sudo apt-get install -y sqlmap
```

### 2.6 Burp Suite (göz + Repeater) — tövsiyə

1. https://portswigger.net/burp — **Professional** (MCP history üçün).
2. **Settings → Suite → REST API** — yandır, `http://127.0.0.1:1337`, API key yarat.
3. **Extensions → BApp Store** — axtar `MCP Server` (PortSwigger) → **Install**.
4. Üst tab **MCP** → **Enabled**.
5. **Always allow HTTP history access** (və lazımdırsa WebSocket / Organizer).
6. **Enable tools that can edit your config** — **söndür** (`Can execute code`).
7. Proxy listener portunu yadda saxla (çox vaxt `8080`).

### 2.7 Optional: Caido

https://caido.io — quraşdır, `127.0.0.1:8080`. History üçün `CAIDO_TOKEN` (API/PAT). Burp ilə **eyni 8080** toqquşmasın: birini başqa porta keçir.

### 2.8 Yoxla

```bash
cd /path/to/verumx8
bash scripts/check-tools.sh
```

`OK` və `OPTIONAL-MISSING` ov üçün kifayətdir. `REQUIRED-MISSING` (`curl`/`jq`/`git`) olanda quraşdır.

---

## 3. Sirlər (chat-ə atma)

```bash
mkdir -p ~/.config/verumx8
nano ~/.config/verumx8/secrets.env
chmod 600 ~/.config/verumx8/secrets.env
```

Nümunə:

```bash
export BURP_HOST='http://127.0.0.1:1337'
export BURP_API_KEY='...'
export BURP_PROXY='http://127.0.0.1:8080'   # Burp Proxy listener ilə EYNİ port
export CAIDO_TOKEN='...'                    # yalnız Caido history
export COOKIE_A='...'
export COOKIE_B='...'
```

`~/.bashrc` sonuna:

```bash
[ -f ~/.config/verumx8/secrets.env ] && . ~/.config/verumx8/secrets.env
```

Yeni terminal. Bu faylı **git-ə və zip paylaşımına salma**.

`AUTH.md`-də cookie dəyəri yox, ad:

```
- id: a
  cookie_env: COOKIE_A
- id: b
  cookie_env: COOKIE_B
```

---

## 4. İlk ov

1. Burp açıq, MCP Enabled, brauzer proxy = `BURP_PROXY`.
2. 2 test account cookie-ləri env-də.
3. AI-yə: `verumx8 start` + proqram səhifəsi / hədəf URL.
4. Skill `engagements/<slug>/` yaradır (`SCOPE.in.md`, `AUTH.md`, …).

Hər tur (AI özü çağırır; əl ilə də olar):

```bash
python3 scripts/intercept_history.py --pull --engagement engagements/<slug>
python3 scripts/coordinate_wave.py --engagement engagements/<slug>
python3 scripts/next_action.py --engagement engagements/<slug>
python3 scripts/debrief_wave.py --engagement engagements/<slug> --wave-id w-0001
```

Repeater (bir URL, max 15 atış):

```bash
python3 scripts/intercept_history.py --send 'https://hedef.example/api/x'
python3 scripts/intercept_history.py --repeater 'https://hedef.example/api/x' --n 8
```

HAR ehtiyat:

```bash
python3 scripts/intercept_history.py --source traffic.har --engagement engagements/<slug>
```

---

## 5. Nə işləyir / nə yoxdur

**Var:** recon fail-closed, dalğa leftover, identity-four, FINDINGS gate (2 OBS), Burp MCP history, Repeater `--send`, solver min 8 / `solver-continue`, proxy choke.

**Yox:** XBOW deyil (min agent, 4-model alloy). Replay default **eyni modeldir**. MFA/mailbox səndəndir. Python FINDINGS yazmır.

---

## 6. Qovluq

```
verumx8/
  SKILL.md          skill qaydaları (AI oxuyur)
  README.md         bu fayl
  scripts/          Python/bash helper-lər
  assets/           kartlar, skeleton
  references/       uzun metodologiya
  tests/            unittest
```

Test:

```bash
python3 -m unittest tests.test_intercept_history tests.test_next_action tests.test_coordinate_wave -q
```
