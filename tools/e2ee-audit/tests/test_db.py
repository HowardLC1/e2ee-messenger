from e2ee_audit import db

ROOM = "!r:localhost"


def answers(**over):
    base = {
        "FROM room_stats_state": [(ROOM, "general")],
        "FROM current_state_events": [(ROOM, "m.megolm.v1.aes-sha2")],
        "GROUP BY": [(ROOM, "m.room.encrypted", 4)],
        "DISTINCT ON": [(ROOM, "m.room.encrypted", "AwgAEpAB")],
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


def test_samples_are_queried_only_when_requested(fake_conn):
    conn = fake_conn(answers())
    db.fetch_all(conn, sample_chars=None)
    assert not any("DISTINCT ON" in sql for sql, _ in conn.executed)

    conn = fake_conn(answers())
    data = db.fetch_all(conn, sample_chars=8)
    assert data.samples == [(ROOM, "m.room.encrypted", "AwgAEpAB")]
