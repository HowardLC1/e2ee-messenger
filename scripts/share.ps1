# Shares the running stand over a temporary public HTTPS address (Cloudflare quick tunnel).
# No account, no domain, no open ports. The address is random and changes on every start;
# it works only while this computer is on and the tunnel is running.
#   .\scripts\share.ps1          start and print the address
#   .\scripts\share.ps1 -Stop    stop sharing (the local stand keeps running)
param([switch]$Stop)
. "$PSScriptRoot\common.ps1"

if ($Stop) {
    Invoke-Checked { docker compose --profile tunnel stop tunnel } 'Stopping the tunnel'
    Invoke-Checked { docker compose --profile tunnel rm -f tunnel } 'Removing the tunnel container'
    Write-Host 'Sharing stopped. The stand is local-only again.'
    return
}

Write-Host 'Starting the tunnel ...'
Invoke-Checked { docker compose --profile tunnel up -d tunnel } 'Starting the tunnel'

$url = $null
for ($i = 0; $i -lt 30 -and -not $url; $i++) {
    Start-Sleep -Seconds 1
    $log = (docker compose --profile tunnel logs tunnel 2>&1) -join "`n"
    if ($log -match 'https://[a-z0-9-]+\.trycloudflare\.com') { $url = $Matches[0] }
}
if (-not $url) { throw 'The tunnel did not report an address in 30 s. See: docker compose --profile tunnel logs tunnel' }

Write-Host ''
Write-Host "Public address: $url"
Write-Host ''
Write-Host 'Anyone with this link can open the login page. Accounts are only the ones you created'
Write-Host '(registration is closed) and their passwords in .env are long and random; Synapse also'
Write-Host 'rate-limits login attempts. Share a demo login only with people you trust, and stop'
Write-Host 'sharing when you are done:  .\scripts\share.ps1 -Stop'
