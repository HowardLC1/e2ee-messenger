"""Command line: e2ee-audit [--identity] [--json] [--show-sample [N]] [--debug]

Exit codes: 0 no WARNING (every room is encrypted; with --identity: no identity resets and
every device verified by its owner), 1 at least one WARNING,
2 could not run the audit (including: nothing to audit).
"""

import argparse
import os
import sys
from pathlib import Path

import psycopg

from . import db
from .identity import build_identity_report
from .output import format_identity_json, format_identity_table, format_json, format_table
from .report import build_report

PASSWORD_VAR = "AUDIT_RO_PASSWORD"


class AuditError(Exception):
    """A problem the user can fix; printed without a traceback."""


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="e2ee-audit",
        description="Show what the admin of a Synapse server can read in its database.",
    )
    p.add_argument(
        "--identity", action="store_true",
        help="instead of rooms: identity resets, and devices their owner never verified",
    )
    p.add_argument("--json", action="store_true", help="print JSON instead of a table")
    p.add_argument(
        "--show-sample", type=int, nargs="?", const=60, default=None, metavar="N",
        help="also print the latest message body / ciphertext per room, cut to N chars (default 60)",
    )
    p.add_argument("--debug", action="store_true", help="show full tracebacks")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5432)
    p.add_argument("--dbname", default="synapse")
    p.add_argument("--user", default="audit_ro")
    p.add_argument(
        "--env-file", default=".env",
        help=f"where to look for {PASSWORD_VAR} if it is not set in the environment (default .env)",
    )
    args = p.parse_args(argv)
    if args.show_sample is not None and args.show_sample < 1:
        p.error("--show-sample must be a positive number")
    if args.identity and args.show_sample is not None:
        p.error("--show-sample is for the room audit, not for --identity")
    return args


def read_password(env_file: str) -> str:
    if os.environ.get(PASSWORD_VAR):
        return os.environ[PASSWORD_VAR]
    path = Path(env_file)
    if path.is_file():
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as e:
            raise AuditError(f"cannot read {env_file}: {e}") from e
        for line in text.splitlines():
            key, sep, value = line.partition("=")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            if sep and key.strip() == PASSWORD_VAR and value:
                return value
    raise AuditError(
        f"{PASSWORD_VAR} is not set. Run from the repository root (it is read from .env) "
        f"or set it: $env:{PASSWORD_VAR} = '...'"
    )


def run(args, connect) -> int:
    password = read_password(args.env_file)
    where = f"{args.host}:{args.port}"
    try:
        conn = connect(
            host=args.host, port=args.port, dbname=args.dbname,
            user=args.user, password=password, connect_timeout=5,
            # The tool never writes, even if pointed at a privileged role; and it never hangs.
            options="-c default_transaction_read_only=on -c statement_timeout=30000",
        )
    except psycopg.OperationalError as e:
        raise AuditError(
            f"cannot connect to Postgres at {where} as {args.user}.\n"
            f"  Is the stand running?  docker compose ps   (start it: .\\scripts\\setup.ps1)\n"
            f"  Is {PASSWORD_VAR} in .env the one the database was created with?\n"
            f"  Details: {str(e).strip()}"
        ) from e
    try:
        if args.identity:
            data = db.fetch_identity(conn)
        else:
            data = db.fetch_all(conn, sample_chars=args.show_sample)
    except psycopg.errors.UndefinedTable as e:
        raise AuditError(
            f"database {args.dbname!r} at {where} has no Synapse tables. Is this a Synapse database?"
        ) from e
    except psycopg.errors.InsufficientPrivilege as e:
        raise AuditError(
            f"{args.user} may not read the Synapse tables ({str(e).strip()}). "
            "Its grants are in postgres/audit-grants.sql; apply them with .\\scripts\\setup.ps1."
        ) from e
    finally:
        conn.close()

    if args.identity:
        users = build_identity_report(data.keys, data.devices, data.signatures)
        if not users:
            raise AuditError(
                f"no users with devices or identity keys in database {args.dbname!r} at {where}: "
                "nothing to audit. Log in to the app first."
            )
        print(format_identity_json(users) if args.json else format_identity_table(users))
        return 1 if any(u.warning for u in users) else 0

    reports = build_report(data.rooms, data.encryption, data.counts, data.samples, data.late_plaintext)
    if not reports:
        # An empty result proves nothing, so it must not look like "all encrypted".
        raise AuditError(
            f"no rooms found in database {args.dbname!r} at {where}: nothing to audit. "
            "Create a room and send a message first."
        )
    print(format_json(reports) if args.json else format_table(reports))
    return 1 if any(r.warning for r in reports) else 0


def main(argv=None, connect=psycopg.connect) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        return run(args, connect)
    except (AuditError, psycopg.Error) as e:
        if args.debug:
            raise
        print(f"e2ee-audit: error: {e}", file=sys.stderr)
        return 2
    except Exception as e:
        # Exit code 1 means "warnings"; a crash must never be mistaken for a finished audit.
        if args.debug:
            raise
        print(f"e2ee-audit: unexpected error: {e!r} (run with --debug for details)", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
