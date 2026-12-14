# Proof 1: what the server admin sees in the database

**Question.** If I run the server, can I read my users' messages?
**Answer, observed on this stand:** not the encrypted ones. The admin sees ciphertext plus a lot of metadata.

Recorded on 2026-12-14 with Synapse v1.167.0, PostgreSQL 16.16, Element Web v1.12.36 (versions pinned in `compose.yaml`).
Everything below was actually run on the stand; outputs are copied as printed, with long values cut (`…`).

## Setup

Three rooms, created by `alice`:

| Room | How it was made | Message sent |
|---|---|---|
| `secret plans` | in Element, encryption on (Element's default for private rooms) | `Meet at the library at 7, bring the printout` |
| `lobby` | through the API, no encryption | `plaintext: my locker code is 4721` |
| `old chat` | through the API; one message, *then* encryption turned on | `sent before encryption was switched on` |

The admin's tool is a read-only Postgres login, `audit_ro` (created by `postgres/init/01-audit-role.sh`).
It cannot write anything: the stand's checks showed `INSERT`, `UPDATE`, `DELETE` and `CREATE TABLE` all rejected.

## 1. Look for the words directly

```powershell
docker compose exec -T -e PGPASSWORD=<AUDIT_RO_PASSWORD> synapse_db `
  psql -h 127.0.0.1 -U audit_ro -d synapse -c "SELECT
    (SELECT count(*) FROM event_json WHERE json ILIKE '%library%') AS library,
    (SELECT count(*) FROM event_json WHERE json ILIKE '%locker%')  AS locker;"
```

```
 library | locker
---------+--------
       0 |      1
```

`event_json` holds the full JSON of every event the server has stored. The word from the encrypted room
appears **nowhere**. The word from the unencrypted room is right there.

## 2. What the encrypted message looks like on disk

```sql
SELECT key, value FROM jsonb_each_text(
  (SELECT json::jsonb -> 'content' FROM event_json
   WHERE event_id = (SELECT event_id FROM events WHERE type = 'm.room.encrypted'
                     ORDER BY stream_ordering DESC LIMIT 1)));
```

```
    key     |                             value
------------+---------------------------------------------------------------
 algorithm  | m.megolm.v1.aes-sha2
 device_id  | KMMEWDINAN
 ciphertext | AwgAEsABOswKeGHWlCBPBvxmKdRrDyiR1YnxgW96LznGtB7vYowSQzN3hfG/…
 sender_key | JjNTgX0q3CDgp1bJMVgkfx9ZwCe1bMU8EfIdN2MP/kM
 session_id | h7Qw0/NMCMjXf/nEF6UvBDeR365a+g0hL32bar0nD5Y
```

The body is a Megolm ciphertext (AES-256 + HMAC-SHA-256). The key that decrypts it (the Megolm session key)
is shared only between the senders' and recipients' devices, inside Olm-encrypted to-device messages,
so the server never holds it in readable form. `sender_key` and `session_id` are public identifiers, not secrets.

## 3. What the admin still sees: metadata

```sql
SELECT e.sender, e.type, to_timestamp(e.origin_server_ts / 1000) AS sent_at, s.name AS room_name
FROM events e LEFT JOIN room_stats_state s USING (room_id)
WHERE e.type = 'm.room.encrypted' ORDER BY e.stream_ordering DESC LIMIT 1;
```

```
      sender      |       type       |        sent_at         |  room_name
------------------+------------------+------------------------+--------------
 @alice:localhost | m.room.encrypted | 2026-12-14 18:16:29+00 | secret plans
```

**Who** sent a message, **when**, and in **which room** (including its name, "secret plans") are all readable.
So are room members, reactions, room topics and the IP addresses clients connect from.
Matrix end-to-end encryption protects message *content*, not these facts.

## 4. The same check, automated: `e2ee-audit`

`tools/e2ee-audit` runs these queries for every room and flags anything readable:

```
STATUS         ENCRYPTED  PLAINTEXT  ROOM                                          NAME
mixed          0          1          !K-8ifUneRWccDiGzBOQAv7L6UxENXqCi4QhruZaRPJ8  old chat
not_encrypted  0          1          !xJcfhhqWnhBICt7cn_cVaHUFSmo9WBpNvjvmREKbCBc  lobby
encrypted      1          0          !N495xnCQrBDE11VaJSckNLh-xOBgQ895q8M2X35vlyo  secret plans

WARNING !K-8ifUneRWccDiGzBOQAv7L6UxENXqCi4QhruZaRPJ8: encrypted now, but readable from before encryption: 1 message
WARNING !xJcfhhqWnhBICt7cn_cVaHUFSmo9WBpNvjvmREKbCBc: encryption is off; 1 message readable by the server admin
3 rooms, 2 with warnings
```

Exit code `1`, because two rooms store readable messages. The `old chat` row is the lesson worth remembering:
**turning encryption on later does not encrypt the history**. Messages sent before stay readable on the server.

## Conclusion

| The admin can read | The admin cannot read |
|---|---|
| messages in rooms without encryption | the text of messages in encrypted rooms |
| messages sent *before* encryption was turned on | |
| who talks to whom, when, room names and members, IPs | |

This matches the threat model in the README: content is protected from the server, metadata is not.
