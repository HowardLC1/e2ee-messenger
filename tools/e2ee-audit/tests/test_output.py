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
