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

The admin's tool is a read-only Postgres login, `audit_ro` (created by `postgres/init/01-audit-role.sh`,
allowed to read only the tables listed in `postgres/audit-grants.sql`; see section 5 for why).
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

## 5. Login tokens: a copy of the database opens every account

Found on 2026-12-19, in a security review of this stand. Synapse keeps every access token in the
`access_tokens` table **in plain text**, and at first `audit_ro` was given `pg_read_all_data`, which
let this "read-only" role read them (values cut here; the full token was never printed):

```
     user_id      | device_id  | token_prefix | len | never_expires
------------------+------------+--------------+-----+---------------
 @alice:localhost | SPKNTTUBGA | syt_YWxp…    |  39 | t
```

One of them, sent to the API, is a full login as alice:

```
GET /_matrix/client/v3/account/whoami   (Authorization: Bearer <token read from the database>)
{"user_id":"@alice:localhost","is_guest":false,"device_id":"SPKNTTUBGA"}
```

So anyone with a database copy (a leaked backup, a "read-only" analytics login) can act as any user:
read the room list and metadata, send messages, join rooms. Like the network eavesdropper in
[Proof 2](02-network.md), they still cannot decrypt past messages: the keys are not in the database.

What changed on the stand:

- **Least privilege.** `audit_ro` now reads only the five tables the audit and these proofs use
  (`postgres/audit-grants.sql`, applied by `setup.ps1`). The same query now fails:
  `ERROR: permission denied for table access_tokens`. Live tests check that it cannot read
  `access_tokens`, `refresh_tokens`, `users`, `e2e_room_keys` or `device_inbox`.
- **Tokens expire.** They never did (`never_expires = t`). With `session_lifetime: 24h` in
  `synapse/override.yaml`, a new login's token stops working after 24 hours (measured: `24.00` hours left
  right after login), and Element then asks for the password again, keeping the device and its keys.

The real admin, who owns the server, still reads the tokens: that is inherent to Synapse, not to this setup.

## Conclusion

| The admin can read | The admin cannot read |
|---|---|
| messages in rooms without encryption | the text of messages in encrypted rooms |
| messages sent *before* encryption was turned on | |
| who talks to whom, when, room names and members, IPs | |
| login tokens, in plain text: enough to act as any user | |

This matches the threat model in the README: content is protected from the server, metadata is not.
