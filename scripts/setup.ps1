# Brings the stand up. Safe to re-run: existing config and data are kept.
#   .\scripts\setup.ps1
. "$PSScriptRoot\common.ps1"

New-DotEnvIfMissing
$null = Read-DotEnv

if (-not (Test-Path 'data\synapse\homeserver.yaml')) {
    Write-Host 'Generating Synapse config and signing key in data\synapse ...'
    Invoke-Checked {
        docker compose run --rm --no-deps `
            -e SYNAPSE_SERVER_NAME=localhost -e SYNAPSE_REPORT_STATS=no `
            synapse generate
    } 'Synapse config generation'
} else {
    Write-Host 'data\synapse\homeserver.yaml exists, keeping it.'
}

Write-Host 'Starting containers and waiting until all are healthy ...'
Invoke-Checked { docker compose up -d --wait } 'docker compose up'

# Synapse has created its tables by now, so the audit role can be granted exactly the ones it needs.
Write-Host 'Granting the audit role (audit_ro) read access to the audited tables only ...'
Invoke-Checked {
    docker compose exec -T synapse_db psql -q -U synapse -d synapse -f /etc/encryptedchat/audit-grants.sql
} 'Applying postgres/audit-grants.sql'

Write-Host ''
Write-Host 'Ready:'
Write-Host '  Element  http://localhost:8080'
Write-Host '  Synapse  http://localhost:8008'
Write-Host 'Next: .\scripts\create-users.ps1'
