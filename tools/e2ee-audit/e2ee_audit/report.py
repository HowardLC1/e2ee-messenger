"""Pure logic: turn rows from the Synapse database into a verdict per room. No I/O here."""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum

# The only algorithm Matrix clients use for room messages (Olm/Megolm, AES-256 + HMAC-SHA-256).
MEGOLM = "m.megolm.v1.aes-sha2"

PLAINTEXT_TYPE = "m.room.message"
ENCRYPTED_TYPE = "m.room.encrypted"


class Status(str, Enum):
    ENCRYPTED = "encrypted"  # Megolm on, no readable messages stored
    MIXED = "mixed"  # Megolm on now, but readable messages are stored (from before it, or sent unencrypted since)
    NOT_ENCRYPTED = "not_encrypted"  # every message is (or would be) stored readable
    UNKNOWN_ALGORITHM = "unknown_algorithm"  # encryption event names an algorithm we cannot vouch for


@dataclass(frozen=True)
class RoomReport:
    room_id: str
    name: str | None
    algorithm: str | None
    encrypted: int
    plaintext: int
    status: Status
    plaintext_sample: str | None = None
    ciphertext_sample: str | None = None
    plaintext_after_encryption: int = 0  # of `plaintext`, those sent after encryption was turned on

    @property
    def warning(self) -> bool:
        return self.status is not Status.ENCRYPTED


def _status(algorithm: str | None, plaintext: int) -> Status:
    if algorithm is None:
        return Status.NOT_ENCRYPTED
    if algorithm != MEGOLM:
        return Status.UNKNOWN_ALGORITHM
    if plaintext:
        return Status.MIXED
    return Status.ENCRYPTED


def build_report(
    rooms: Iterable[tuple[str, str | None]],
    encryption: Iterable[tuple[str, str | None]],
    counts: Iterable[tuple[str, str, int]],
    samples: Iterable[tuple[str, str, str | None]] = (),
    late_plaintext: Iterable[tuple[str, int]] = (),
) -> list[RoomReport]:
    """Merge the query results into one report per room, rooms with warnings first.

    rooms:      (room_id, name)
    encryption: (room_id, algorithm) from the room's current m.room.encryption state
    counts:     (room_id, event_type, number_of_events)
    samples:    (room_id, event_type, truncated body or ciphertext)
    late_plaintext: (room_id, readable messages sent after encryption was turned on)
    """
    late = dict(late_plaintext)
    names = dict(rooms)
    algorithms = dict(encryption)
    counted: dict[tuple[str, str], int] = {}
    for room_id, event_type, n in counts:
        counted[(room_id, event_type)] = counted.get((room_id, event_type), 0) + n
    sampled = {(room_id, event_type): text for room_id, event_type, text in samples}

    room_ids = set(names) | set(algorithms) | {room_id for room_id, _ in counted}

    reports = []
    for room_id in room_ids:
        plaintext = counted.get((room_id, PLAINTEXT_TYPE), 0)
        algorithm = algorithms.get(room_id)
        reports.append(
            RoomReport(
                room_id=room_id,
                name=names.get(room_id),
                algorithm=algorithm,
                encrypted=counted.get((room_id, ENCRYPTED_TYPE), 0),
                plaintext=plaintext,
                status=_status(algorithm, plaintext),
                plaintext_sample=sampled.get((room_id, PLAINTEXT_TYPE)),
                ciphertext_sample=sampled.get((room_id, ENCRYPTED_TYPE)),
                plaintext_after_encryption=late.get(room_id, 0),
            )
        )
    return sorted(reports, key=lambda r: (not r.warning, r.room_id))
