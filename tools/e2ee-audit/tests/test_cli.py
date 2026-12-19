import json

import psycopg
import pytest

from e2ee_audit.__main__ import main

ROOM = "!r:localhost"


def encrypted_db():
    return {
        "FROM room_stats_state": [(ROOM, "general")],
        "AS latest_encryption": [(ROOM, "m.megolm.v1.aes-sha2")],
        "GROUP BY e.room_id, e.type": [(ROOM, "m.room.encrypted", 4)],
        "AS encrypted_since": [],
        "DISTINCT ON (room_id, type)": [(ROOM, "m.room.encrypted", "AwgAEpAB")],
    }


@pytest.fixture(autouse=True)
def password(monkeypatch):
    monkeypatch.setenv("AUDIT_RO_PASSWORD", "test-password-123")


def run(argv, conn=None, error=None):
    calls = []

    def connect(**kwargs):
        calls.append(kwargs)
        if error:
            raise error
        return conn

    return main(argv, connect=connect), calls


def test_all_encrypted_exits_0_and_closes_connection(fake_conn, capsys):
    conn = fake_conn(encrypted_db())
    code, calls = run([], conn)
    assert code == 0
    assert conn.closed
    assert calls[0]["user"] == "audit_ro"
    assert calls[0]["password"] == "test-password-123"
    assert ROOM in capsys.readouterr().out


def test_plaintext_room_exits_1(fake_conn, capsys):
    db = encrypted_db() | {"AS latest_encryption": [], "GROUP BY e.room_id, e.type": [(ROOM, "m.room.message", 1)]}
    code, _ = run([], fake_conn(db))
    assert code == 1
    assert "WARNING" in capsys.readouterr().out


def test_json_flag(fake_conn, capsys):
    code, _ = run(["--json"], fake_conn(encrypted_db()))
    assert code == 0
    assert json.loads(capsys.readouterr().out)["summary"]["warnings"] == 0


def test_show_sample_passes_length(fake_conn, capsys):
    conn = fake_conn(encrypted_db())
    run(["--show-sample", "5"], conn)
    sample_sql = [params for sql, params in conn.executed if "DISTINCT ON (room_id, type)" in sql]
    assert sample_sql and 5 in sample_sql[0]
    assert "AwgAEpAB" in capsys.readouterr().out


def test_unreachable_db_exits_2_with_hint_and_no_traceback(capsys):
    code, _ = run([], error=psycopg.OperationalError("connection refused"))
    err = capsys.readouterr().err
    assert code == 2
    assert "127.0.0.1:5432" in err
    assert "docker compose" in err
    assert "Traceback" not in err


def test_not_a_synapse_db_exits_2(fake_conn, capsys):
    class BrokenConn(fake_conn):
        def cursor(self):
            raise psycopg.errors.UndefinedTable('relation "room_stats_state" does not exist')

    code, _ = run([], BrokenConn({}))
    assert code == 2
    assert "Synapse" in capsys.readouterr().err


def test_debug_shows_the_real_exception():
    with pytest.raises(Exception) as info:
        run(["--debug"], error=psycopg.OperationalError("boom"))
    assert isinstance(info.value.__cause__, psycopg.OperationalError)


def test_show_sample_must_be_positive():
    with pytest.raises(SystemExit) as info:
        main(["--show-sample", "0"])
    assert info.value.code == 2


def test_password_falls_back_to_env_file(monkeypatch, tmp_path, fake_conn):
    monkeypatch.delenv("AUDIT_RO_PASSWORD")
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nAUDIT_RO_PASSWORD=from-file-123\nOTHER=x\n")
    code, calls = run(["--env-file", str(env_file)], fake_conn(encrypted_db()))
    assert code == 0
    assert calls[0]["password"] == "from-file-123"


def test_missing_password_exits_2(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("AUDIT_RO_PASSWORD")
    code, calls = run(["--env-file", str(tmp_path / "missing.env")])
    assert code == 2
    assert calls == []
    assert "AUDIT_RO_PASSWORD" in capsys.readouterr().err


def test_connection_is_read_only_with_timeout(fake_conn):
    _, calls = run([], fake_conn(encrypted_db()))
    assert "default_transaction_read_only=on" in calls[0]["options"]
    assert "statement_timeout" in calls[0]["options"]


def test_no_rooms_is_an_error_not_all_clear(fake_conn, capsys):
    empty = {k: [] for k in encrypted_db()}
    code, _ = run([], fake_conn(empty))
    assert code == 2
    assert "nothing to audit" in capsys.readouterr().err


def test_missing_privilege_exits_2(fake_conn, capsys):
    class NoGrant(fake_conn):
        def cursor(self):
            raise psycopg.errors.InsufficientPrivilege("permission denied for table events")

    code, _ = run([], NoGrant({}))
    assert code == 2
    err = capsys.readouterr().err
    # Points at the fix: the grants are (re)applied by setup.ps1 from postgres/audit-grants.sql
    assert "setup.ps1" in err and "audit-grants.sql" in err


def test_unexpected_crash_exits_2_not_1(fake_conn, capsys):
    class Crashing(fake_conn):
        def cursor(self):
            raise RuntimeError("bug")

    code, _ = run([], Crashing({}))
    assert code == 2
    assert "unexpected error" in capsys.readouterr().err


@pytest.mark.parametrize("value", ['"quoted-pass-123"', "'quoted-pass-123'"])
def test_env_file_quotes_are_stripped(monkeypatch, tmp_path, fake_conn, value):
    monkeypatch.delenv("AUDIT_RO_PASSWORD")
    env_file = tmp_path / ".env"
    env_file.write_text(f"AUDIT_RO_PASSWORD={value}\n")
    _, calls = run(["--env-file", str(env_file)], fake_conn(encrypted_db()))
    assert calls[0]["password"] == "quoted-pass-123"


def test_unreadable_env_file_exits_2(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("AUDIT_RO_PASSWORD")
    env_file = tmp_path / ".env"
    env_file.write_bytes(b"AUDIT_RO_PASSWORD=\xff\xfe\xfa")
    code, _ = run(["--env-file", str(env_file)])
    assert code == 2
    assert "cannot read" in capsys.readouterr().err


BOB = "@bob:localhost"


def identity_db(resets=False):
    keys = [(BOB, "master", 5, "ed25519:m1"), (BOB, "self_signing", 6, "ed25519:s1")]
    if resets:
        keys += [(BOB, "master", 11, "ed25519:m2"), (BOB, "self_signing", 12, "ed25519:s2")]
    return {
        "FROM e2e_cross_signing_keys": keys,
        "FROM devices": [(BOB, "PHONE", "Chrome", 1)],
        "FROM e2e_cross_signing_signatures": [(BOB, "PHONE", "ed25519:s1")],
    }


def test_identity_clean_exits_0_and_runs_no_room_queries(fake_conn, capsys):
    # The fake connection fails on any query it has no answer for, so room queries would exit 2.
    code, _ = run(["--identity"], fake_conn(identity_db()))
    assert code == 0
    assert BOB in capsys.readouterr().out


def test_identity_reset_exits_1(fake_conn, capsys):
    code, _ = run(["--identity"], fake_conn(identity_db(resets=True)))
    assert code == 1
    assert "identity reset" in capsys.readouterr().out


def test_identity_json(fake_conn, capsys):
    code, _ = run(["--identity", "--json"], fake_conn(identity_db(resets=True)))
    assert code == 1
    assert json.loads(capsys.readouterr().out)["summary"]["warnings"] == 1


def test_identity_with_nothing_to_audit_exits_2(fake_conn, capsys):
    empty = {k: [] for k in identity_db()}
    code, _ = run(["--identity"], fake_conn(empty))
    assert code == 2
    assert "nothing to audit" in capsys.readouterr().err


def test_identity_and_show_sample_do_not_mix():
    with pytest.raises(SystemExit) as e:
        main(["--identity", "--show-sample"])
    assert e.value.code == 2
