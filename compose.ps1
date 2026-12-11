$ErrorActionPreference = "Stop"
$ComposeArgs = $args
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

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

if (-not (Test-Path ".env")) {
    if (-not (Test-Path ".env.example")) {
        throw ".env.example not found; cannot create .env."
    }

    $envContent = [System.IO.File]::ReadAllText((Resolve-Path ".env.example").Path)
    $envContent = $envContent.Replace("replace-with-strong-random-jwt-secret-at-least-32-chars", (New-RandomHex32))
    $envContent = $envContent.Replace("replace-with-strong-32-byte-aes-gcm-master-key", (New-RandomHex32))
    $envContent = $envContent.Replace("replace-with-random-sandbox-exec-token", (New-RandomHex32))

    $envPath = Join-Path $ScriptDir ".env"
    $encoding = New-Object System.Text.UTF8Encoding($false)
    $stream = [System.IO.File]::Open($envPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $writer = New-Object System.IO.StreamWriter($stream, $encoding)
        try {
            $writer.Write($envContent)
        } finally {
            $writer.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
    Write-Host "[INFO] Created .env from .env.example with fresh random secrets." -ForegroundColor Green
}

$docker = Get-Command docker -ErrorAction SilentlyContinue
if ($docker) {
    & docker compose version *> $null
    if ($LASTEXITCODE -eq 0) {
        & docker compose @ComposeArgs
        exit $LASTEXITCODE
    }
}

$legacyCompose = Get-Command docker-compose -ErrorAction SilentlyContinue
if ($legacyCompose) {
    & docker-compose @ComposeArgs
    exit $LASTEXITCODE
}

throw "Docker Compose is required to run compose.ps1."
