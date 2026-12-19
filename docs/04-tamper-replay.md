# Proof 4: forged, replayed and injected messages

**Question.** Someone holds alice's access token: the server admin (Synapse keeps tokens in plain text,
[Proof 1, section 5](01-database.md)) or anyone who stole it. They cannot read alice's encrypted messages, but
can they *change* one, *send one again*, or slip an unencrypted message into her encrypted room?

**Answer, observed on this stand:**

| What the attacker sends, as alice | What bob's Element shows |
|---|---|
| a copy of her message with one bit of the ciphertext flipped | **rejected**: "Unable to decrypt" (invalid signature) |
| the same encrypted message again, unchanged | **accepted**: the message appears twice, with **no warning** |
| a plaintext message in the encrypted room | shown, marked with a small red **"Not encrypted"** icon |

So Megolm stops forgery, but on this version not replay, and an unencrypted message gets only a small icon.
`e2ee-audit` now flags the third case from the server side.

Recorded on 2026-12-19 with Element Web v1.12.36 (matrix-rust-sdk crypto 0.19.1, vodozemac 0.11.2) and
Synapse v1.167.0.

## Setup

Two throwaway users, `p4alice` and `p4bob`, each logged in from its own isolated browser profile (separate
storage, so separate keys). They were deactivated afterwards. p4alice created an encrypted room *proof 4*
(`m.megolm.v1.aes-sha2`), invited p4bob, and sent:

> Proof 4: meet at gate B at 18:00

p4bob's Element decrypted it: wire type `m.room.encrypted`, body as sent, no decryption failure.

## The attack

The attacker took p4alice's token from the `access_tokens` table (as the database owner; the audit role
`audit_ro` can no longer read it) and used only the normal client API, as alice:

1. **Replay:** `GET` the original event, then `PUT` its `content` unchanged as a new `m.room.encrypted` event.
2. **Tamper:** the same, with one bit flipped in byte 12 of the decoded `ciphertext`, which falls inside the
   AES-encrypted payload, before the MAC and the signature:
   ```python
   raw = bytearray(b64decode(original["ciphertext"]))
   raw[12] ^= 0x01
   ```
3. **Inject:** a plain `m.room.message`: "Change of plan: gate C at 17:00".

The server accepted all three, since the token is genuine:

```
original algorithm: m.megolm.v1.aes-sha2 session: Y8qgUBWeZOnP…
replay    -> $A7QeDDo8bL4AXaMlleLV4x2HF5RMmUp4HrLyqLUFRwA
tampered  -> $ltIHQf7YErVESogbRW0DCiwcP_-JVli12iogJUUzrg0
plaintext -> $K6-PYeW6bJoI9F_HQ8AJpZcXHUhkJ_elJdYtmq72Z_w
```

## What bob sees

From p4bob's client (`MatrixEvent` state and `getEncryptionInfoForEvent`), after a page reload:

| Event | Decrypted body | Result |
|---|---|---|
| original | Proof 4: meet at gate B at 18:00 | OK, no shield |
| replay | Proof 4: meet at gate B at 18:00 | OK, no shield: indistinguishable from the original |
| tampered | *(none)* | `DecryptionError: The signature on the message was invalid` |
| plaintext | Change of plan: gate C at 17:00 | not encrypted; Element shows the red icon |

![bob's view: the message twice, the forgery rejected, the plaintext with a red icon](img/proof4-bob.png)

(The interface is in Russian: «Не удалось расшифровать сообщение» is "Unable to decrypt message", and hovering
the red icon shows «Не зашифровано», "Not encrypted".)

**Why the forgery fails.** A Megolm message ends with an HMAC-SHA-256 tag and an Ed25519 signature by the
sender's device over everything before it. Flipping one bit breaks both; vodozemac checks the signature first,
so that is the error it reports. Without alice's device keys, which never leave her browser, a valid change is
not possible.

**Why the replay passes.** The copy carries the same session and the same ratchet index, so it decrypts with
the same key to the same text. The Matrix specification asks clients to catch exactly this: "Clients must guard
against replay attacks by keeping track of the ratchet indices of Megolm sessions. They should reject messages
with a ratchet index that they have already decrypted" (Client-Server API, *End-to-End Encryption*,
`m.megolm.v1.aes-sha2`). This version of Element did not. What the attacker gains is limited: they can only
repeat alice's own earlier words, with a new timestamp, not write new ones. Still, "meet at gate B" sent again
tomorrow means something different.

**The injected plaintext** is a real message from alice's account as far as the server is concerned. The only
signal is the small red icon next to it, easy to miss on a phone.

## Detecting it from the server: `e2ee-audit`

Before this proof the audit counted every readable message in an encrypted room as "from before encryption".
It now tells the two apart, because a readable message sent *after* encryption was turned on means a client
that does not encrypt, or someone using a stolen token:

```
STATUS         ENCRYPTED  PLAINTEXT  ROOM                                          NAME
mixed          3          1          !Lzwp4MZmKXrGxK-Y8nn3HLsgvP0Ad_wWGCMjhyEpzj0
...
WARNING !Lzwp4MZmKXrGxK-Y8nn3HLsgvP0Ad_wWGCMjhyEpzj0: encrypted now, but sent unencrypted after encryption was turned on: 1 message
```

The replay and the forgery cannot be told apart from honest messages on the server: it sees only ciphertext.

This proof also found a bug in the audit. Once both users were deactivated, Synapse dropped the room's current
state (it does that when the last local user leaves), and the audit, which read encryption from
`current_state_events`, reported the room as "encryption is off". It now reads the latest accepted
`m.room.encryption` event from `events`, and a live test checks that a room everyone has left still counts as
encrypted. The room name, which also lives in that state, is still lost; the table shows an empty NAME.

## Conclusions

| Attack (with a user's token) | Stopped by | Seen by the user | Seen by `e2ee-audit` |
|---|---|---|---|
| Change an encrypted message | Megolm signature and MAC | "Unable to decrypt" | no |
| Send an encrypted message again | **nothing** on this version | no | no |
| Send an unencrypted message | nothing | small red icon | **yes**, `WARNING` |

The fixes are on the client: Element should reject a reused ratchet index, as the specification asks, and could
refuse to show unencrypted messages in an encrypted room. On the server side, tokens that expire (24 hours on
this stand) and an admin who cannot read them shorten how long a stolen one works.
