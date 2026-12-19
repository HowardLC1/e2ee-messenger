#!/bin/sh
# Runs once, on the first start of an empty database volume
# (changing AUDIT_RO_PASSWORD later needs: docker compose down -v).
# Creates the login used by tools/e2ee-audit, with no table access yet:
#   - the tables it may read are granted by postgres/audit-grants.sql, which scripts/setup.ps1
#     applies once Synapse has created them (they do not exist yet when this runs);
#   - what keeps it read-only is that it gets SELECT and nothing else;
#     default_transaction_read_only is only a safety net against accidents (a session could turn it off).
# The password is read inside psql with \getenv, so it never appears in a process command line.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv pw AUDIT_RO_PASSWORD
CREATE ROLE audit_ro LOGIN PASSWORD :'pw';
ALTER ROLE audit_ro SET default_transaction_read_only = on;
SQL
