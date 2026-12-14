# Creates the demo accounts alice and bob (registration is closed, so this is the only way in).
# Safe to re-run: existing users are left as they are.
#   .\scripts\create-users.ps1
. "$PSScriptRoot\common.ps1"

$envValues = Read-DotEnv

foreach ($user in 'alice', 'bob') {
    Write-Host "Creating @${user}:localhost ..."
    # The password travels as an environment variable passed by name (-e NEW_USER_PASSWORD),
    # so it never appears in a command line. Two Windows PowerShell 5.1 traps are avoided on purpose:
    #  - piping it to docker's stdin may prepend a UTF-8 BOM, silently changing the password;
    #  - double quotes inside native-command arguments are stripped, so the sh snippet has none
    #    (printenv needs no quoting; register_new_matrix_user strips the trailing newline).
    $env:NEW_USER_PASSWORD = $envValues["$($user.ToUpper())_PASSWORD"]
    try {
        Invoke-Checked {
            docker compose exec -T -e NEW_USER_PASSWORD synapse sh -c `
                'printenv NEW_USER_PASSWORD | register_new_matrix_user -c /data/homeserver.yaml --user $0 --password-file /dev/stdin --no-admin --exists-ok http://localhost:8008' `
                $user
        } "Creating user $user"
    } finally {
        Remove-Item Env:NEW_USER_PASSWORD
    }
}

Write-Host 'Done. Log in at http://localhost:8080 as alice or bob (passwords are in .env).'
