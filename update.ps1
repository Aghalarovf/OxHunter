<#
.SYNOPSIS
    OxHunter Zero-Data-Loss In-Place Updater (Windows PowerShell)

.DESCRIPTION
    Pulls latest updates from https://github.com/Aghalarovf/OxHunter.git,
    rebuilds ONLY changed Docker Compose services, runs Alembic schema migrations,
    and warns if new keys were added to .env.example — without ever touching .env,
    engagements/, or PostgreSQL / Redis Docker volumes.

.EXAMPLE
    .\update.ps1
    .\update.ps1 -Branch main -All
    .\update.ps1 -NoRestart
    .\update.ps1 -Stash
#>
[CmdletBinding()]
param(
    [string]$Branch = "main",
    [switch]$All,
    [switch]$NoRestart,
    [switch]$Stash
)

$ErrorActionPreference = "Stop"

# Always use BuildKit layer/mount caching so unchanged layers are never rebuilt.
$env:DOCKER_BUILDKIT = "1"
$env:COMPOSE_DOCKER_CLI_BUILD = "1"

$RepoUrl = if ($env:OXHUNTER_REPO_URL) { $env:OXHUNTER_REPO_URL } else { "https://github.com/Aghalarovf/OxHunter.git" }
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Error "git is required to run update.ps1."
    exit 1
}

$HasDockerCompose = $false
if (-not $NoRestart) {
    $null = & docker compose version 2>$null
    if ($LASTEXITCODE -eq 0) {
        $HasDockerCompose = $true
    } else {
        Write-Warning "Docker Compose not available; continuing with Git update only."
        $NoRestart = $true
    }
}

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host " OxHunter In-Place Updater (branch: $Branch)" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

$FirstGitSync = $false
$StashCreated = $false
$OldHead = ""
$NewHead = ""

if (-not (Test-Path ".git")) {
    Write-Host "[INFO] No .git directory found (e.g. ZIP install). Bootstrapping Git safely..."
    Write-Host "[INFO] Untracked local files (.env, engagements/) will NOT be overwritten."
    & git init | Out-Null
    & git remote add origin $RepoUrl
    & git fetch origin $Branch
    if ($LASTEXITCODE -ne 0) { throw "git fetch origin $Branch failed." }
    & git reset --mixed "origin/$Branch"
    & git checkout -f "origin/$Branch" -- .
    & git branch -M $Branch
    & git branch --set-upstream-to="origin/$Branch" $Branch 2>$null
    $NewHead = (& git rev-parse HEAD).Trim()
    $FirstGitSync = $true
    Write-Host "[OK] Synced working tree to origin/$Branch ($($NewHead.Substring(0, 8)))." -ForegroundColor Green
} else {
    $null = & git remote get-url origin 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[INFO] Adding missing origin remote: $RepoUrl"
        & git remote add origin $RepoUrl
    }

    & git diff --quiet
    $DirtyWork = ($LASTEXITCODE -ne 0)
    & git diff --cached --quiet
    $DirtyIndex = ($LASTEXITCODE -ne 0)

    if ($DirtyWork -or $DirtyIndex) {
        if ($Stash) {
            $Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
            $StashMsg = "oxhunter-update-$Stamp"
            Write-Host "[INFO] Stashing local tracked changes ($StashMsg)..."
            & git stash push -m $StashMsg
            if ($LASTEXITCODE -ne 0) { throw "git stash push failed." }
            $StashCreated = $true
        } else {
            Write-Error "Local tracked files have uncommitted changes. Commit them or re-run with: .\update.ps1 -Stash"
            exit 1
        }
    }

    $OldHead = (& git rev-parse HEAD).Trim()
    Write-Host "[INFO] Fetching origin/$Branch..."
    & git fetch origin $Branch
    if ($LASTEXITCODE -ne 0) { throw "git fetch origin $Branch failed." }

    $CurrentBranch = (& git rev-parse --abbrev-ref HEAD).Trim()
    if ($CurrentBranch -ne $Branch) {
        Write-Host "[INFO] Switching branch $CurrentBranch -> $Branch..."
        & git checkout $Branch 2>$null
        if ($LASTEXITCODE -ne 0) {
            & git checkout -b $Branch "origin/$Branch"
        }
    }

    Write-Host "[INFO] Pulling fast-forward updates..."
    & git pull --ff-only origin $Branch
    if ($LASTEXITCODE -ne 0) { throw "git pull --ff-only origin $Branch failed." }
    $NewHead = (& git rev-parse HEAD).Trim()

    if ($OldHead -eq $NewHead) {
        Write-Host "[OK] Already up to date at $($NewHead.Substring(0, 8))." -ForegroundColor Green
    } else {
        Write-Host "[OK] Updated $($OldHead.Substring(0, 8)) -> $($NewHead.Substring(0, 8))." -ForegroundColor Green
    }
}

# ------------------------------------------------------------------------------
# Auto-create .env from .env.example on first run (never overwrites existing .env)
# ------------------------------------------------------------------------------
function New-RandomHex32 {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
}

if (Test-Path ".env.example") {
    if (-not (Test-Path ".env")) {
        $envContent = [System.IO.File]::ReadAllText((Resolve-Path ".env.example").Path)
        $envContent = $envContent.Replace("replace-with-strong-random-jwt-secret-at-least-32-chars", (New-RandomHex32))
        $envContent = $envContent.Replace("replace-with-strong-32-byte-aes-gcm-master-key", (New-RandomHex32))
        $envContent = $envContent.Replace("replace-with-random-sandbox-exec-token", (New-RandomHex32))
        [System.IO.File]::WriteAllText((Join-Path $ScriptDir ".env"), $envContent, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "[INFO] Created .env from .env.example with fresh random secrets. Edit .env to customize HOST_IP, ports, or DEV_ADMIN_PASSWORD." -ForegroundColor Green
    } else {
        $EnvKeys = @{}
        foreach ($line in Get-Content ".env") {
            $trimmed = $line.Trim()
            if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
            if ($trimmed -match "^([A-Za-z_][A-Za-z0-9_]*)\s*=") {
                $EnvKeys[$Matches[1]] = $true
            }
        }
        $MissingKeys = @()
        foreach ($line in Get-Content ".env.example") {
            $trimmed = $line.Trim()
            if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
            if ($trimmed -match "^([A-Za-z_][A-Za-z0-9_]*)\s*=") {
                $k = $Matches[1]
                if (-not $EnvKeys.ContainsKey($k)) {
                    $MissingKeys += $k
                }
            }
        }
        if ($MissingKeys.Count -gt 0) {
            Write-Host ""
            Write-Warning "New environment variable(s) found in .env.example that are missing from .env:"
            foreach ($k in $MissingKeys) {
                Write-Host "       - $k" -ForegroundColor Yellow
            }
            Write-Host "       Review .env.example and add any needed values to .env." -ForegroundColor Yellow
            Write-Host ""
        }
    }
}

# ------------------------------------------------------------------------------
# Selective service rebuild & zero-data-loss DB migration
# ------------------------------------------------------------------------------
if ($NoRestart) {
    Write-Host "[INFO] -NoRestart set; skipping Docker Compose rebuild and migrations."
} elseif ($HasDockerCompose) {
    $ChProxy = $false; $ChRunner = $false; $ChApi = $false; $ChWeb = $false
    $RecreateOnly = $false
    $UpToDate = $false

    if ($All -or $FirstGitSync) {
        $ChProxy = $true; $ChRunner = $true; $ChApi = $true; $ChWeb = $true
    } elseif ($OldHead -and ($OldHead -ne $NewHead)) {
        $ChangedFiles = & git diff --name-only $OldHead $NewHead
        foreach ($f in $ChangedFiles) {
            if ($f -like "apps/api/*") { $ChApi = $true }
            elseif ($f -like "apps/web/*") { $ChWeb = $true }
            elseif ($f -like "services/safety-proxy/*") { $ChProxy = $true }
            elseif ($f -like "sandboxes/verumx-runner/*" -or $f -like "verumx8-8.50.0/*" -or $f -eq "OxBurp/OxSpaSidecar.py") { $ChRunner = $true }
            elseif ($f -eq "docker-compose.yml") {
                # Config-only change: recreate containers WITHOUT rebuilding images.
                $RecreateOnly = $true
            }
        }
    }

    # Single de-duplicated build list (verumx-runner before api/web; each image built once).
    $SvcList = @()
    if ($ChProxy)  { $SvcList += "safety-proxy" }
    if ($ChRunner) { $SvcList += "verumx-runner" }
    if ($ChApi)    { $SvcList += "api" }
    if ($ChWeb)    { $SvcList += "web" }

    if ($SvcList.Count -gt 0) {
        Write-Host "[INFO] Rebuilding & updating changed service(s): $($SvcList -join ', ')"
        Write-Host "[INFO] Preserving Docker volumes (oxhunter_pgdata, oxhunter_redisdata), .env, and engagements/."
        & docker compose up -d --build @SvcList
        if ($LASTEXITCODE -ne 0) { throw "docker compose up -d --build failed." }
    }

    if ($RecreateOnly) {
        Write-Host "[INFO] docker-compose.yml changed; applying configuration (no image rebuild)..."
        & docker compose up -d
        if ($LASTEXITCODE -ne 0) { throw "docker compose up -d failed." }
    }

    if ($SvcList.Count -eq 0 -and -not $RecreateOnly) {
        $Running = @(& docker compose ps --status running --services 2>$null)
        $Missing = @("postgres", "redis", "safety-proxy", "verumx-runner", "api", "web") | Where-Object { $Running -notcontains $_ }
        if ($Missing.Count -gt 0) {
            Write-Host "[INFO] Service(s) not running: $($Missing -join ', '). Starting them (builds only missing images)..."
            & docker compose up -d
            if ($LASTEXITCODE -ne 0) { throw "docker compose up -d failed." }
        } else {
            $UpToDate = $true
            Write-Host "All services are already up to date and running." -ForegroundColor Green
        }
    }

    if (-not $UpToDate) {
        $RunningServices = & docker compose ps --status running --services 2>$null
        if ($RunningServices -contains "api") {
            Write-Host "[INFO] Running database migrations (alembic upgrade head)..."
            & docker compose exec -T api alembic upgrade head
            if ($LASTEXITCODE -ne 0) { throw "alembic upgrade head failed." }
            Write-Host "[OK] Database schema is up to date." -ForegroundColor Green
        } else {
            Write-Host "[INFO] api service is not currently running; skipping alembic upgrade head."
        }
    }
}

if ($StashCreated) {
    Write-Host "[INFO] Restoring stashed local tracked changes (git stash pop)..."
    & git stash pop
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "git stash pop reported conflicts; resolve them manually (stash preserved)."
    }
}

Write-Host "[DONE] OxHunter update complete." -ForegroundColor Green
