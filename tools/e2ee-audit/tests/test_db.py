from e2ee_audit import db

ROOM = "!r:localhost"


def answers(**over):
    base = {
        "FROM room_stats_state": [(ROOM, "general")],
        "AS latest_encryption": [(ROOM, "m.megolm.v1.aes-sha2")],
        "GROUP BY e.room_id, e.type": [(ROOM, "m.room.encrypted", 4)],
        "AS encrypted_since": [],
        "DISTINCT ON (room_id, type)": [(ROOM, "m.room.encrypted", "AwgAEpAB")],
    }
    base.update(over)
    return base


def test_values_are_passed_as_parameters_not_inside_sql(fake_conn):
    conn = fake_conn(answers())
    db.fetch_all(conn, sample_chars=10)

    for sql, params in conn.executed:
        for literal in ("m.room.message", "m.room.encrypted", "m.room.encryption"):
            assert literal not in sql, f"{literal!r} is hard-coded into: {sql}"
    all_params = [p for _, params in conn.executed if params for p in params]
    assert "m.room.encryption" in all_params
    assert ["m.room.message", "m.room.encrypted"] in all_params
    assert 10 in all_params


def test_fetch_all_returns_rows_for_report(fake_conn):
    data = db.fetch_all(fake_conn(answers()), sample_chars=None)
    assert data.rooms == [(ROOM, "general")]
    assert data.encryption == [(ROOM, "m.megolm.v1.aes-sha2")]
    assert data.counts == [(ROOM, "m.room.encrypted", 4)]
    assert data.samples == []
    assert data.late_plaintext == []


def test_samples_are_queried_only_when_requested(fake_conn):
    conn = fake_conn(answers())
    db.fetch_all(conn, sample_chars=None)
    assert not any("DISTINCT ON (room_id, type)" in sql for sql, _ in conn.executed)

    conn = fake_conn(answers())
    data = db.fetch_all(conn, sample_chars=8)
    assert data.samples == [(ROOM, "m.room.encrypted", "AwgAEpAB")]


BOB = "@bob:localhost"
IDENTITY = {
    "FROM e2e_cross_signing_keys": [(BOB, "master", 5, "ed25519:m")],
    "FROM devices": [(BOB, "PHONE", "Chrome", 1)],
    "FROM e2e_cross_signing_signatures": [(BOB, "PHONE", "ed25519:s")],
}


def test_fetch_identity_returns_rows_for_identity_report(fake_conn):
    data = db.fetch_identity(fake_conn(IDENTITY))
    assert data.keys == [(BOB, "master", 5, "ed25519:m")]
    assert data.devices == [(BOB, "PHONE", "Chrome", 1)]
    assert data.signatures == [(BOB, "PHONE", "ed25519:s")]


def test_identity_key_types_are_parameters_not_inside_sql(fake_conn):
    conn = fake_conn(IDENTITY)
    db.fetch_identity(conn)
    for sql, _ in conn.executed:
        assert "self_signing" not in sql and "'master'" not in sql
    assert any(params and ["master", "self_signing"] in params for _, params in conn.executed)
