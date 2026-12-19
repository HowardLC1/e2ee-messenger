"""Runs the real SQL against the running stand (Synapse schema of the pinned version).

The fake connection in the other tests cannot tell whether the SQL is valid; this can.
Skipped when the stand is not running.
"""

from pathlib import Path

import psycopg
import pytest

from e2ee_audit import db
from e2ee_audit.__main__ import AuditError, read_password

REPO_ENV = Path(__file__).resolve().parents[3] / ".env"


@pytest.fixture(scope="module")
def conn():
    try:
        password = read_password(str(REPO_ENV))
        c = psycopg.connect(
            host="127.0.0.1", port=5432, dbname="synapse", user="audit_ro",
            password=password, connect_timeout=3,
        )
    except (AuditError, psycopg.OperationalError) as e:
        pytest.skip(f"stand not running: {e}")
    yield c
    c.close()


def test_queries_run_against_real_schema(conn):
    data = db.fetch_all(conn, sample_chars=20)
    for row in data.rooms + data.encryption:
        assert len(row) == 2
    for room_id, event_type, n in data.counts:
        assert room_id.startswith("!") and event_type in db.EVENT_TYPES and n > 0
    for _, _, text in data.samples:
        assert text is None or len(text) <= 20


def test_audit_role_cannot_write(conn):
    # devices is a table the role may read, so this fails only because writing is not allowed
    with pytest.raises(psycopg.Error):
        with conn.cursor() as cur:
            cur.execute("UPDATE devices SET display_name = 'x'")
    conn.rollback()


def test_audit_role_reads_devices(conn):
    # Proof 3 (docs/03-devices.md) reads the devices table as audit_ro
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM devices")
        assert cur.fetchone()[0] >= 0


# Synapse stores access tokens in plain text: reading one is enough to act as that user.
# The audit role must not be able to read these, nor password hashes or key backups.
@pytest.mark.parametrize(
    "table", ["access_tokens", "refresh_tokens", "users", "e2e_room_keys", "device_inbox"]
)
def test_audit_role_cannot_read_secrets(conn, table):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with conn.cursor() as cur:
            cur.execute(f"SELECT 1 FROM {table} LIMIT 1")
    conn.rollback()


def test_identity_queries_run_against_real_schema(conn):
    data = db.fetch_identity(conn)
    for user_id, keytype, stream_id, key_id in data.keys:
        assert user_id.startswith("@") and keytype in ("master", "self_signing")
        assert isinstance(stream_id, int) and key_id.startswith("ed25519:")
    for user_id, device_id, _, _ in data.devices:
        assert user_id.startswith("@") and device_id
    for user_id, device_id, key_id in data.signatures:
        assert user_id.startswith("@") and key_id.startswith("ed25519:")


def test_late_plaintext_query_runs_against_real_schema(conn):
    for room_id, n in db.fetch_all(conn, sample_chars=None).late_plaintext:
        assert room_id.startswith("!") and n > 0


def test_rooms_everyone_left_still_count_as_encrypted(conn):
    # When the last local user leaves (or is deactivated), Synapse drops the room's current state.
    # The encryption event itself stays in `events`, so the room must not be reported as unencrypted.
    with conn.cursor() as cur:
        cur.execute(
            "SELECT DISTINCT room_id FROM events WHERE type = 'm.room.encryption' AND state_key = ''"
            " AND rejection_reason IS NULL"
        )
        expected = {row[0] for row in cur.fetchall()}
    found = {room_id for room_id, algorithm in db.fetch_all(conn, sample_chars=None).encryption if algorithm}
    assert expected <= found
