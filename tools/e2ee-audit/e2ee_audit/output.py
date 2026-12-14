"""Render the report as a human-readable table or as JSON."""

import json

from .report import RoomReport, Status

COLUMNS = ("STATUS", "ENCRYPTED", "PLAINTEXT", "ROOM", "NAME")

# What "encrypted" proves, and what it does not. Printed with every table so the verdict
# is never read as "the server learns nothing".
SCOPE = (
    "Scope: 'encrypted' means message bodies are stored only as Megolm ciphertext.\n"
    "The server still sees metadata: who is in a room, who sent what and when, room names\n"
    "and topics, reactions, and IP addresses. Those are not protected by Matrix E2EE."
)


def _safe(text: str) -> str:
    """Room names and message bodies come from users: escape control characters so they
    cannot forge output lines or send escape sequences to the terminal."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def _messages(n: int) -> str:
    return f"{n} message" + ("" if n == 1 else "s")


def _summary(reports: list[RoomReport]) -> str:
    warnings = sum(r.warning for r in reports)
    return f"{len(reports)} rooms, {warnings} with warnings"


def format_table(reports: list[RoomReport]) -> str:
    if not reports:
        return "No rooms found in this database."

    rows = [
        (r.status.value, str(r.encrypted), str(r.plaintext), r.room_id, _safe(r.name or ""))
        for r in reports
    ]
    widths = [max(len(row[i]) for row in [COLUMNS, *rows]) for i in range(len(COLUMNS))]
    line = "  ".join("{:<%d}" % w for w in widths)

    out = [line.format(*COLUMNS).rstrip()]
    out += [line.format(*row).rstrip() for row in rows]

    has_samples = any(r.plaintext_sample or r.ciphertext_sample for r in reports)
    if has_samples:
        out.append("")
        out.append("Samples (latest event of each type, as stored in the database):")
        for r in reports:
            if r.plaintext_sample:
                out.append(f"  {r.room_id}  readable:   {_safe(r.plaintext_sample)}")
            if r.ciphertext_sample:
                out.append(f"  {r.room_id}  ciphertext: {_safe(r.ciphertext_sample)}")

    out.append("")
    for r in reports:
        if r.warning:
            out.append(f"WARNING {r.room_id}: {_explain(r)}")
    out.append(_summary(reports))
    out.append("")
    out.append(SCOPE)
    return "\n".join(out)


def _explain(r: RoomReport) -> str:
    if r.algorithm is None:
        return f"encryption is off; {_messages(r.plaintext)} readable by the server admin"
    if r.status is Status.MIXED:
        return f"encrypted now, but readable from before encryption: {_messages(r.plaintext)}"
    return f"unknown encryption algorithm {r.algorithm!r}"


def format_json(reports: list[RoomReport]) -> str:
    return json.dumps(
        {
            "rooms": [
                {
                    "room_id": r.room_id,
                    "name": r.name,
                    "status": r.status.value,
                    "algorithm": r.algorithm,
                    "encrypted_events": r.encrypted,
                    "plaintext_events": r.plaintext,
                    "warning": r.warning,
                    "plaintext_sample": r.plaintext_sample,
                    "ciphertext_sample": r.ciphertext_sample,
                }
                for r in reports
            ],
            "summary": {"rooms": len(reports), "warnings": sum(r.warning for r in reports)},
            "scope": SCOPE.replace("\n", " "),
        },
        indent=2,
        ensure_ascii=False,
    )
