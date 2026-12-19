from e2ee_audit.report import MEGOLM, Status, build_report

ROOM = "!abc:localhost"


def one(rooms, encryption=(), counts=()):
    [report] = build_report(rooms=rooms, encryption=encryption, counts=counts)
    return report


def test_encrypted_room_is_ok():
    r = one(
        rooms=[(ROOM, "secret plans")],
        encryption=[(ROOM, MEGOLM)],
        counts=[(ROOM, "m.room.encrypted", 7)],
    )
    assert r.status is Status.ENCRYPTED
    assert (r.encrypted, r.plaintext) == (7, 0)
    assert r.name == "secret plans"
    assert not r.warning


def test_room_without_encryption_warns():
    r = one(rooms=[(ROOM, "lobby")], counts=[(ROOM, "m.room.message", 3)])
    assert r.status is Status.NOT_ENCRYPTED
    assert r.algorithm is None
    assert r.plaintext == 3
    assert r.warning


def test_encryption_enabled_later_leaves_plaintext_and_warns():
    r = one(
        rooms=[(ROOM, None)],
        encryption=[(ROOM, MEGOLM)],
        counts=[(ROOM, "m.room.message", 2), (ROOM, "m.room.encrypted", 5)],
    )
    assert r.status is Status.MIXED
    assert (r.encrypted, r.plaintext) == (5, 2)
    assert r.warning


def test_empty_encrypted_room_is_ok():
    r = one(rooms=[(ROOM, None)], encryption=[(ROOM, MEGOLM)])
    assert r.status is Status.ENCRYPTED
    assert (r.encrypted, r.plaintext) == (0, 0)
    assert not r.warning


def test_empty_unencrypted_room_warns():
    # nothing leaked yet, but every future message would be stored in plaintext
    r = one(rooms=[(ROOM, None)])
    assert r.status is Status.NOT_ENCRYPTED
    assert r.warning


def test_unknown_algorithm_warns():
    r = one(
        rooms=[(ROOM, None)],
        encryption=[(ROOM, "org.example.rot13")],
        counts=[(ROOM, "m.room.encrypted", 1)],
    )
    assert r.status is Status.UNKNOWN_ALGORITHM
    assert r.algorithm == "org.example.rot13"
    assert r.warning


def test_rooms_seen_only_in_events_are_still_reported():
    # room_stats_state is filled asynchronously; a room must not disappear from the audit
    reports = build_report(
        rooms=[],
        encryption=[],
        counts=[("!late:localhost", "m.room.message", 1)],
    )
    assert [r.room_id for r in reports] == ["!late:localhost"]
    assert reports[0].warning


def test_warnings_are_listed_first_then_by_room_id():
    reports = build_report(
        rooms=[("!b:localhost", None), ("!a:localhost", None), ("!c:localhost", None)],
        encryption=[("!a:localhost", MEGOLM), ("!c:localhost", MEGOLM)],
        counts=[],
    )
    assert [r.room_id for r in reports] == ["!b:localhost", "!a:localhost", "!c:localhost"]


def test_plaintext_sent_after_encryption_is_counted_separately():
    # Proof 4: someone with a user's token sends an unencrypted message into an encrypted room.
    [r] = build_report(
        rooms=[(ROOM, "x")],
        encryption=[(ROOM, MEGOLM)],
        counts=[(ROOM, "m.room.message", 3), (ROOM, "m.room.encrypted", 2)],
        late_plaintext=[(ROOM, 1)],
    )
    assert r.status is Status.MIXED
    assert r.plaintext == 3 and r.plaintext_after_encryption == 1
