# Shared helpers, dot-sourced by setup.ps1 and create-users.ps1.
$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$RequiredEnvKeys = 'POSTGRES_PASSWORD', 'AUDIT_RO_PASSWORD', 'ALICE_PASSWORD', 'BOB_PASSWORD'

# First run: creates .env from .env.example with a fresh random password for every
# placeholder (24 bytes from the OS CSPRNG, hex). Never touches an existing .env.
function New-DotEnvIfMissing {
    $path = Join-Path $RepoRoot '.env'
    if (Test-Path $path) { return }
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $lines = foreach ($line in Get-Content (Join-Path $RepoRoot '.env.example')) {
        if ($line -match '^([A-Z_][A-Z0-9_]*)=change-me$') {
            $bytes = New-Object byte[] 24
            $rng.GetBytes($bytes)
            "$($Matches[1])=" + (-join ($bytes | ForEach-Object { $_.ToString('x2') }))
        } else { $line }
    }
    $rng.Dispose()
    # ASCII, no BOM: docker compose reads this file too
    [IO.File]::WriteAllLines($path, [string[]]$lines, [Text.Encoding]::ASCII)
    Write-Host 'Created .env with random passwords (git-ignored; the demo logins are in it).'
}

# Parses .env (KEY=VALUE lines, # comments) and fails if a required key is missing or still a placeholder.
function Read-DotEnv {
    $path = Join-Path $RepoRoot '.env'
    if (-not (Test-Path $path)) {
        throw ".env not found. Run: Copy-Item .env.example .env   then set every password in it."
    }
    $values = @{}
    foreach ($line in Get-Content $path) {
        if ($line -match '^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*?)\s*$') { $values[$Matches[1]] = $Matches[2] }
    }
    foreach ($key in $RequiredEnvKeys) {
        if (-not $values[$key] -or $values[$key] -eq 'change-me') {
            throw ".env: set a real value for $key (it is empty or still 'change-me')."
        }
        # docker compose strips quotes and expands $ in .env, this parser does not; a restricted
        # alphabet guarantees both read exactly the same password.
        if ($values[$key] -notmatch '^[A-Za-z0-9._~-]{16,}$') {
            throw ".env: $key must be at least 16 characters of A-Z a-z 0-9 . _ ~ - (no quotes or spaces)."
        }
    }
    return $values
}

# Runs a native command and stops the script if it fails.
# Success is judged by the exit code only: docker writes progress to stderr, which
# Windows PowerShell 5.1 would otherwise turn into a terminating error.
function Invoke-Checked([scriptblock]$Command, [string]$What) {
    $ErrorActionPreference = 'Continue'
    & $Command 2>&1 | ForEach-Object { Write-Host "$_" }
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}
