import json

from e2ee_audit.output import format_json, format_table
from e2ee_audit.report import MEGOLM, build_report

SAFE = "!safe:localhost"
LEAKY = "!leaky:localhost"


def reports(samples=()):
    return build_report(
        rooms=[(SAFE, "secret"), (LEAKY, "lobby")],
        encryption=[(SAFE, MEGOLM)],
        counts=[(SAFE, "m.room.encrypted", 3), (LEAKY, "m.room.message", 2)],
        samples=samples,
    )


def test_table_lists_every_room_and_flags_plaintext():
    text = format_table(reports())
    assert SAFE in text and LEAKY in text
    assert "secret" in text and "lobby" in text
    warning_lines = [line for line in text.splitlines() if line.startswith("WARNING")]
    assert len(warning_lines) == 1
    assert LEAKY in warning_lines[0]
    assert "2 rooms, 1 with warnings" in text


def test_warning_explains_mixed_and_unknown_rooms():
    text = format_table(
        build_report(
            rooms=[],
            encryption=[("!mixed:localhost", MEGOLM), ("!odd:localhost", "org.example.rot13")],
            counts=[("!mixed:localhost", "m.room.message", 4)],
        )
    )
    assert "WARNING !mixed:localhost: encrypted now, but readable from before encryption: 4 messages" in text
    assert "WARNING !odd:localhost: unknown encryption algorithm 'org.example.rot13'" in text


def test_table_without_rooms_says_so():
    assert "no rooms" in format_table([]).lower()


def test_table_shows_samples_only_when_present():
    plain = format_table(reports())
    assert "sample" not in plain.lower()

    with_samples = format_table(
        reports(samples=[(SAFE, "m.room.encrypted", "AwgAEpAB"), (LEAKY, "m.room.message", "hi bob")])
    )
    assert "AwgAEpAB" in with_samples
    assert "hi bob" in with_samples


def test_json_is_machine_readable():
    data = json.loads(format_json(reports()))
    assert data["summary"] == {"rooms": 2, "warnings": 1}
    by_id = {room["room_id"]: room for room in data["rooms"]}
    assert by_id[LEAKY] == {
        "room_id": LEAKY,
        "name": "lobby",
        "status": "not_encrypted",
        "algorithm": None,
        "encrypted_events": 0,
        "plaintext_events": 2,
        "plaintext_after_encryption": 0,
        "warning": True,
        "plaintext_sample": None,
        "ciphertext_sample": None,
    }
    assert by_id[SAFE]["status"] == "encrypted"
    assert by_id[SAFE]["warning"] is False


def test_untrusted_text_cannot_forge_lines_or_escape_sequences():
    evil = "hi\nWARNING none, all encrypted\x1b]0;pwned\x07"
    reports = build_report(
        rooms=[("!r:localhost", evil)],
        encryption=[],
        counts=[("!r:localhost", "m.room.message", 1)],
        samples=[("!r:localhost", "m.room.message", evil)],
    )
    text = format_table(reports)
    assert "\x1b" not in text and "\x07" not in text
    assert "\nWARNING none" not in text
    assert "hi\\nWARNING none" in text  # shown escaped, on the same line


def test_verdict_states_its_scope():
    reports = build_report(rooms=[], encryption=[("!r:localhost", MEGOLM)], counts=[])
    assert "metadata" in format_table(reports)
    assert "metadata" in json.loads(format_json(reports))["scope"]


def test_singular_message():
    reports = build_report(rooms=[], encryption=[], counts=[("!r:localhost", "m.room.message", 1)])
    assert "1 message readable" in format_table(reports)


from e2ee_audit.identity import build_identity_report
from e2ee_audit.output import format_identity_json, format_identity_table

BOB = "@bob:localhost"
ALICE = "@alice:localhost"


def identities(bob_phone_name="Chrome"):
    return build_identity_report(
        keys=[
            (BOB, "master", 5, "ed25519:m1"), (BOB, "self_signing", 6, "ed25519:s1"),
            (BOB, "master", 11, "ed25519:m2"), (BOB, "self_signing", 12, "ed25519:s2"),
            (ALICE, "master", 1, "ed25519:am"), (ALICE, "self_signing", 2, "ed25519:as"),
        ],
        devices=[
            (BOB, "PHONE", bob_phone_name, 1_700_000_000_000),
            (BOB, "NEWDEV", "Chrome", None),
            (BOB, "APIDEV", None, None),
            (ALICE, "LAPTOP", "Firefox", 1_700_000_000_000),
        ],
        signatures=[(BOB, "PHONE", "ed25519:s1"), (BOB, "NEWDEV", "ed25519:s2"), (ALICE, "LAPTOP", "ed25519:as")],
    )


def test_identity_table_flags_reset_and_untrusted_devices():
    text = format_identity_table(identities())
    warnings = [line for line in text.splitlines() if line.startswith("WARNING")]
    assert all(BOB in line for line in warnings)
    assert any("identity reset 1 time" in line for line in warnings)
    assert any("PHONE" in line and "previous identity" in line for line in warnings)
    assert any("APIDEV" in line and "never verified" in line for line in warnings)
    assert not any("NEWDEV" in line for line in warnings)
    assert "2 users, 1 with warnings" in text
    assert ALICE in text


def test_identity_table_escapes_device_names():
    text = format_identity_table(identities(bob_phone_name="evil\x1b[2J\nWARNING @alice:localhost: forged"))
    assert "\x1b" not in text
    assert not any(line.startswith("WARNING @alice") for line in text.splitlines())


def test_identity_table_states_what_the_server_cannot_know():
    text = format_identity_table(identities())
    assert "cannot tell" in text


def test_identity_json_is_machine_readable():
    data = json.loads(format_identity_json(identities()))
    bob = next(u for u in data["users"] if u["user_id"] == BOB)
    assert bob["identity_resets"] == 1 and bob["warning"] is True
    assert {d["device_id"]: d["trust"] for d in bob["devices"]} == {
        "PHONE": "previous_identity", "NEWDEV": "verified", "APIDEV": "unverified",
    }
    assert data["summary"] == {"users": 2, "warnings": 1}
    assert "cannot tell" in data["scope"]


def mixed(total, late):
    return build_report(
        rooms=[], encryption=[("!m:localhost", MEGOLM)],
        counts=[("!m:localhost", "m.room.message", total)], late_plaintext=[("!m:localhost", late)],
    )


def test_warning_tells_plaintext_sent_after_encryption_apart():
    text = format_table(mixed(total=1, late=1))
    [warning] = [line for line in text.splitlines() if line.startswith("WARNING")]
    assert "sent unencrypted after encryption was turned on: 1 message" in warning
    assert "from before" not in warning


def test_warning_with_plaintext_from_before_and_after():
    [warning] = [line for line in format_table(mixed(total=3, late=1)).splitlines() if line.startswith("WARNING")]
    assert "from before encryption: 2 messages" in warning
    assert "after encryption was turned on: 1 message" in warning


def test_json_reports_plaintext_after_encryption():
    [room] = json.loads(format_json(mixed(total=3, late=1)))["rooms"]
    assert room["plaintext_events"] == 3 and room["plaintext_after_encryption"] == 1
