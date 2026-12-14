#!/bin/sh
# Runs once, on the first start of an empty database volume
# (changing AUDIT_RO_PASSWORD later needs: docker compose down -v).
# Creates the login used by tools/e2ee-audit:
#   - pg_read_all_data is what makes it read-only: SELECT on every table, no write grants;
#   - default_transaction_read_only is only a safety net against accidents (a session could turn it off).
# The password is read inside psql with \getenv, so it never appears in a process command line.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv pw AUDIT_RO_PASSWORD
CREATE ROLE audit_ro LOGIN PASSWORD :'pw';
GRANT pg_read_all_data TO audit_ro;
ALTER ROLE audit_ro SET default_transaction_read_only = on;
SQL
