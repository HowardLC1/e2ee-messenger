"""Read-only queries against Synapse's database.

These tables are Synapse internals, not a stable API. Checked against Synapse v1.167.0
(the version pinned in compose.yaml). Every value is passed as a query parameter.
"""

from dataclasses import dataclass

from .report import ENCRYPTED_TYPE, PLAINTEXT_TYPE

EVENT_TYPES = [PLAINTEXT_TYPE, ENCRYPTED_TYPE]

ROOMS_SQL = "SELECT room_id, name FROM room_stats_state"

# The room's latest accepted encryption setting and the algorithm named in it. Read from `events`,
# not `current_state_events`: Synapse drops a room's current state once its last local user leaves
# (or is deactivated), and the room would then look unencrypted although its messages are not.
ENCRYPTION_SQL = """
SELECT latest_encryption.room_id, j.json::jsonb -> 'content' ->> 'algorithm'
FROM (SELECT DISTINCT ON (room_id) room_id, event_id
      FROM events
      WHERE type = %s AND state_key = %s AND rejection_reason IS NULL AND NOT outlier
      ORDER BY room_id, stream_ordering DESC) AS latest_encryption
JOIN event_json j ON j.event_id = latest_encryption.event_id
"""

# Messages are counted as readable only while their body is still stored: after a redaction
# Synapse eventually prunes the body from event_json, and then the admin cannot read it either.
COUNTS_SQL = """
SELECT e.room_id, e.type, count(*)
FROM events e
JOIN event_json j ON j.event_id = e.event_id
WHERE e.type = ANY(%s)
  AND (e.type <> %s OR j.json::jsonb -> 'content' ? 'body')
GROUP BY e.room_id, e.type
"""

# Readable messages sent *after* the room's encryption was turned on (by stream position): from a
# client that did not encrypt, or from someone holding a user's access token (Proof 4).
# Counted like COUNTS_SQL, so these are a subset of its plaintext count.
LATE_PLAINTEXT_SQL = """
SELECT e.room_id, count(*)
FROM events e
JOIN event_json j ON j.event_id = e.event_id
JOIN (SELECT room_id, min(stream_ordering) AS encrypted_since
      FROM events WHERE type = %s GROUP BY room_id) enc
  ON enc.room_id = e.room_id AND e.stream_ordering > enc.encrypted_since
WHERE e.type = %s AND j.json::jsonb -> 'content' ? 'body'
GROUP BY e.room_id
"""

# Latest event of each type per room: the readable body, or the Megolm ciphertext, cut to N chars.
# The latest event ids are picked first, so only those few rows have their JSON parsed.
SAMPLES_SQL = """
SELECT l.room_id, l.type,
       left(CASE WHEN l.type = %s THEN j.json::jsonb -> 'content' ->> 'body'
                 ELSE j.json::jsonb -> 'content' ->> 'ciphertext' END, %s)
FROM (SELECT DISTINCT ON (room_id, type) room_id, type, event_id
      FROM events
      WHERE type = ANY(%s)
      ORDER BY room_id, type, stream_ordering DESC) l
JOIN event_json j ON j.event_id = l.event_id
"""


@dataclass
class AuditData:
    rooms: list
    encryption: list
    counts: list
    samples: list
    late_plaintext: list


def _query(conn, sql, params=None) -> list:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


@dataclass
class IdentityData:
    keys: list
    devices: list
    signatures: list


# Every master and self-signing key ever uploaded, one row per key id ("ed25519:<public key>").
# Only public keys: cross-signing private keys never reach the server unencrypted.
IDENTITY_KEYS_SQL = """
SELECT k.user_id, k.keytype, k.stream_id, key_id
FROM e2e_cross_signing_keys k, jsonb_object_keys(k.keydata::jsonb -> 'keys') AS key_id
WHERE k.keytype = ANY(%s)
"""

# Visible devices only: Synapse also stores each cross-signing key as a hidden "device".
DEVICES_SQL = "SELECT user_id, device_id, display_name, last_seen FROM devices WHERE NOT hidden"

# A user's own keys signing their own devices (signatures of other users' keys are left out).
SIGNATURES_SQL = """
SELECT user_id, target_device_id, key_id
FROM e2e_cross_signing_signatures
WHERE user_id = target_user_id
"""


def fetch_identity(conn) -> IdentityData:
    """Run every query the identity report needs."""
    return IdentityData(
        keys=_query(conn, IDENTITY_KEYS_SQL, (["master", "self_signing"],)),
        devices=_query(conn, DEVICES_SQL),
        signatures=_query(conn, SIGNATURES_SQL),
    )


def fetch_all(conn, sample_chars: int | None) -> AuditData:
    """Run every query the report needs. Samples are read only when sample_chars is given."""
    return AuditData(
        rooms=_query(conn, ROOMS_SQL),
        encryption=_query(conn, ENCRYPTION_SQL, ("m.room.encryption", "")),
        counts=_query(conn, COUNTS_SQL, (EVENT_TYPES, PLAINTEXT_TYPE)),
        samples=(
            _query(conn, SAMPLES_SQL, (PLAINTEXT_TYPE, sample_chars, EVENT_TYPES))
            if sample_chars
            else []
        ),
        late_plaintext=_query(conn, LATE_PLAINTEXT_SQL, ("m.room.encryption", PLAINTEXT_TYPE)),
    )
