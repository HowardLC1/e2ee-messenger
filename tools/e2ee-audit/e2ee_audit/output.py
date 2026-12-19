"""Render the report as a human-readable table or as JSON."""

import json

from .identity import DeviceTrust, Trust, UserIdentity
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
        before = r.plaintext - r.plaintext_after_encryption
        parts = []
        if before:
            parts.append(f"readable from before encryption: {_messages(before)}")
        if r.plaintext_after_encryption:
            parts.append(
                f"sent unencrypted after encryption was turned on: {_messages(r.plaintext_after_encryption)}"
            )
        return "encrypted now, but " + "; ".join(parts)
    return f"unknown encryption algorithm {r.algorithm!r}"


IDENTITY_COLUMNS = ("USER", "RESETS", "VERIFIED", "PREVIOUS_ID", "UNVERIFIED")

# What the server can and cannot conclude. Printed with every identity report.
IDENTITY_SCOPE = (
    "Scope: an identity reset means a new master key was uploaded. The server cannot tell who did it:\n"
    "the user on a new device without their recovery key, someone with their password, or the server\n"
    "admin. Ask the person through another channel. 'previous_id' devices were verified by the identity\n"
    "that was replaced; after an attack like Proof 3 that is the real owner's device."
)


def _device(d: DeviceTrust) -> str:
    return f"{d.device_id} ({_safe(d.display_name) if d.display_name else 'no name'})"


def format_identity_table(users: list[UserIdentity]) -> str:
    if not users:
        return "No users with devices or identity keys found."

    def count(u: UserIdentity, trust: Trust) -> str:
        return str(sum(d.trust is trust for d in u.devices))

    rows = [
        (u.user_id, str(u.resets), count(u, Trust.VERIFIED), count(u, Trust.PREVIOUS_IDENTITY),
         count(u, Trust.UNVERIFIED))
        for u in users
    ]
    widths = [max(len(row[i]) for row in [IDENTITY_COLUMNS, *rows]) for i in range(len(IDENTITY_COLUMNS))]
    line = "  ".join("{:<%d}" % w for w in widths)
    out = [line.format(*IDENTITY_COLUMNS).rstrip()]
    out += [line.format(*row).rstrip() for row in rows]

    out.append("")
    for u in users:
        if u.resets:
            times = "time" if u.resets == 1 else "times"
            out.append(f"WARNING {u.user_id}: identity reset {u.resets} {times} (a new master key was uploaded)")
        for d in u.devices:
            if d.trust is Trust.PREVIOUS_IDENTITY:
                out.append(f"WARNING {u.user_id}: device {_device(d)} is verified only by a previous identity")
            elif d.trust is Trust.UNVERIFIED:
                out.append(f"WARNING {u.user_id}: device {_device(d)} was never verified by its owner")
    warnings = sum(u.warning for u in users)
    out.append(f"{len(users)} users, {warnings} with warnings")
    out.append("")
    out.append(IDENTITY_SCOPE)
    return "\n".join(out)


def format_identity_json(users: list[UserIdentity]) -> str:
    return json.dumps(
        {
            "users": [
                {
                    "user_id": u.user_id,
                    "master_keys": u.master_keys,
                    "identity_resets": u.resets,
                    "warning": u.warning,
                    "devices": [
                        {
                            "device_id": d.device_id,
                            "display_name": d.display_name,
                            "last_seen_ms": d.last_seen_ms,
                            "trust": d.trust.value,
                        }
                        for d in u.devices
                    ],
                }
                for u in users
            ],
            "summary": {"users": len(users), "warnings": sum(u.warning for u in users)},
            "scope": IDENTITY_SCOPE.replace("\n", " "),
        },
        indent=2,
        ensure_ascii=False,
    )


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
                    "plaintext_after_encryption": r.plaintext_after_encryption,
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
