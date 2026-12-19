# EncryptedChat

A private messenger on [Matrix](https://matrix.org) with end-to-end encryption, and a set of experiments
that check that encryption **from the attacker's side**: the server admin reading the database, and
someone recording the network traffic, and someone who logs in with a stolen password.

**Project page:** https://howardlc1.github.io/e2ee-messenger/

![EncryptedChat: an encrypted room](docs/img/chat.png)

The question this project answers with evidence, not with claims:

> If I run the server, see all the traffic, or know your password, what can I actually read?

| | Server admin (database) | Network eavesdropper (plain HTTP) |
|---|---|---|
| Text of messages in an encrypted room | **no** (0 matches) | **no** (0 matches) |
| Text of messages in an unencrypted room | yes | yes |
| Messages sent *before* encryption was turned on | yes | – |
| Who talks to whom, when, room names, members | yes | yes |
| Login tokens (take over the session) | **yes**, Synapse stores them in plain text | **yes**, which is why HTTPS is still required |

And an attacker who logs in as bob with his password on a new device:

| | Result |
|---|---|
| Messages sent before the attacker logged in | **cannot decrypt** (the server gives ciphertext, 0 keys) |
| Messages sent after the attacker reset bob's identity | **readable**, unless alice heeds the "identity was reset" warning |

And someone holding alice's login token (the server admin reads them from the database), sending as alice:

| | What bob's Element shows |
|---|---|
| Her encrypted message with one bit changed | **rejected**, "Unable to decrypt" (invalid signature) |
| The same encrypted message sent again | **shown again, with no warning** (replay is not detected) |
| An unencrypted message in the encrypted room | shown, with only a small red "Not encrypted" icon |

Details and exact commands: [Proof 1: database](docs/01-database.md) · [Proof 2: network](docs/02-network.md) · [Proof 3: a new device](docs/03-devices.md) · [Proof 4: forged and replayed messages](docs/04-tamper-replay.md).

## What is mine and what is not

I did not write a messenger or any cryptography. Rolling your own crypto is the classic mistake in security,
so the encryption is done by well-reviewed open-source software, used unmodified from official Docker images:

| Component | Role | License |
|---|---|---|
| [Synapse](https://github.com/element-hq/synapse) v1.167.0 | Matrix server | AGPL-3.0-or-later |
| [Element Web](https://github.com/element-hq/element-web) v1.12.36 | web app; does the Olm/Megolm encryption in the browser | AGPL-3.0-or-later or GPL-3.0-or-later |
| [PostgreSQL](https://www.postgresql.org) 16.16 | Synapse's database | PostgreSQL License |

What I built (MIT, see [LICENSE](LICENSE)):

- **The stand** (`compose.yaml`, `synapse/`, `postgres/`, `scripts/`): one command brings up a closed server
  on `127.0.0.1` only. Registration is off, federation is off, pinned versions, no secrets in git.
  The scripts work around two Windows PowerShell 5.1 quirks that silently corrupted passwords
  (a UTF-8 BOM on piped input, stripped quotes in native arguments).
- **`e2ee-audit`** (`tools/e2ee-audit`): a Python tool that looks at the Synapse database the way its admin
  would and reports, room by room, whether messages are stored encrypted or readable, and with `--identity`
  spots identity resets like the one in Proof 3. 69 tests, including
  live checks of its SQL against the real Synapse schema.
- **A least-privilege database role** for the audit (`audit_ro`): it can only read the tables the audit
  needs, so the tool *cannot* change anything, and cannot read login tokens, which Synapse keeps in plain text
  (a review found the first version could, see [Proof 1, section 5](docs/01-database.md)).
- **Expiring logins:** access tokens stop working 24 hours after login instead of never.
- **Security headers** on every response (`element/nginx.conf.template`): a strict Content Security Policy
  (scripts only from this origin, no inline scripts, no framing by other sites), `nosniff`,
  `Referrer-Policy: no-referrer`, a Permissions Policy, HSTS when shared over HTTPS, and no nginx version.
  Checked in a browser: login, the WebAssembly crypto and sending an encrypted message all work under it.
- **Hardened containers** (`compose.yaml`, after the CIS Docker Benchmark): two networks, so the web app and
  the tunnel cannot reach PostgreSQL; every container without Linux capabilities it does not need (no raw
  sockets), with `no-new-privileges` and process and memory limits; a read-only filesystem for the two that
  face visitors; images pinned by digest.
- **The experiments** in [`docs/`](docs/), run on the stand and written down with their real output.
- **The EncryptedChat look** (`element/`): a messenger-style dark theme, my own icon, and a fix for a
  see-through dialog, added to the stock Element image through nginx without forking it.

## How E2EE works in Matrix

- Every device has its own identity keys (Curve25519, Ed25519), generated on the device. The server stores only the public halves.
- **Olm** (a Double Ratchet, like Signal) is a 1:1 encrypted channel between two devices. Here it is used to deliver room keys.
- **Megolm** encrypts the room messages themselves. Each sender's session ratchets forward, so every message gets a fresh key (`m.megolm.v1.aes-sha2`: AES-256-CBC + HMAC-SHA-256).
- The sender shares its Megolm session key with each recipient device over Olm. A new device gets no keys for earlier messages unless key backup is enabled: that is [Proof 3](docs/03-devices.md).
- The server only stores and relays `m.room.encrypted` events: ciphertext plus a session id. This is what `e2ee-audit` counts.
- Element Web does all of this in the browser, with the Rust crypto library (vodozemac) compiled to WebAssembly.

## Threat model

**Protected:** the *content* of messages (and files) in encrypted rooms that were already sent, against the
server, its admin, anyone with a copy of its database, and anyone reading the network traffic. The decryption
keys exist only on the users' devices (and, if a user sets up a recovery key, in a backup on the server that
is encrypted with that key).

**Not protected:**

- **Metadata.** The server knows who is in which room, who sent a message and when, room names and topics,
  reactions, and IP addresses. Matrix E2EE does not hide these.
- **Rooms without encryption,** and messages sent before encryption was turned on in a room.
- **Replayed and unencrypted messages from a stolen token.** Megolm stops a changed message, but Element v1.12.36
  shows a re-sent copy of an old one as new, although the specification asks clients to reject it, and shows an
  unencrypted message in an encrypted room with only a small icon ([Proof 4](docs/04-tamper-replay.md)).
  `e2ee-audit` flags the unencrypted ones.
- **A compromised device.** Malware on a phone or laptop reads messages after they are decrypted, and the keys
  stored on the device open its whole history, not only new messages (see *Forward secrecy* below).
- **A stolen password, going forward.** It cannot unlock past messages, but it can join future ones if contacts
  ignore the warning that the user's identity was reset ([Proof 3](docs/03-devices.md)).
- **A malicious server admin, going forward.** The admin needs no password: Synapse's admin API can log in as any
  user (`POST /_synapse/admin/v1/users/<user>/login`) or set a new password, and the admin can then do what the
  attacker in Proof 3 did. Past messages stay unreadable, and contacts see the same "identity was reset" warning,
  which is the only defence. On this stand the admin API answers only on `127.0.0.1:8008` and is not reachable
  through the app or the tunnel; the attack was not run here, since the stand has no admin account.
  The admin also reads every login token in the database ([Proof 1, section 5](docs/01-database.md)).
- **The connection itself.** This stand uses plain HTTP on purpose, to make the experiments clearer.
  Without TLS an eavesdropper gets login tokens. A real deployment needs HTTPS. When the stand is shared through
  the Cloudflare tunnel, HTTPS ends at Cloudflare: Cloudflare sees what the plain-HTTP eavesdropper sees
  (passwords at login, tokens, metadata), but not the text of encrypted messages.

**Forward secrecy, and its limits.** Element encrypts room messages with Megolm, not with the per-message
Double Ratchet of Signal (Matrix uses that design, Olm, only to deliver Megolm keys between devices). A Megolm
session is a one-way hash ratchet: whoever holds it from message *N* reads *N* and everything after, but nothing
before. There is no Diffie-Hellman step inside a session, so a leaked session key keeps working until the
session is replaced: when someone leaves the room or removes a device, and otherwise after a week or 100 messages
(the defaults; the rooms on this stand set no other values). And recipients keep the keys they received so that
they can scroll back, which is why a stolen device, or a stolen recovery key together with the server's backup,
reveals the history. Signal-style per-message forward secrecy would make the history unreadable after the fact,
including to its owner on a new device.

**Assumptions:** Element's and Synapse's code does what it says (it is open source and has been audited
independently, but I did not audit it); users verify each other and set up a recovery key (without one, losing every device means losing the history, see Proof 3).

## Quick start

Windows 10/11 with Docker Desktop running, PowerShell, Git, Python 3.11+ (for the audit tool).

```powershell
git clone <this repository> EncryptedChat
cd EncryptedChat

.\scripts\setup.ps1          # first run: creates .env with random passwords, starts the stand
.\scripts\create-users.ps1   # creates the demo accounts alice and bob
```

Open **http://localhost:8080** and log in as `alice` or `bob`. The passwords are in `.env`
(`ALICE_PASSWORD`, `BOB_PASSWORD`). Create a room (encryption is on by default) and send a message.

Then look at it from the admin's side:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e .\tools\e2ee-audit
.\.venv\Scripts\e2ee-audit --show-sample 40
```

| Exit code | Meaning |
|---|---|
| `0` | every room stores messages encrypted |
| `1` | at least one room stores readable messages (each one is listed as a `WARNING`) |
| `2` | the audit could not run (stand not started, wrong password, no rooms yet) |

`--identity` switches to the defender's view of [Proof 3](docs/03-devices.md): for each user, how many times
their identity was reset, and which devices are verified by the current identity, only by a replaced one,
or never. Exit code `1` then means at least one reset or one device its owner never verified.

`--json` prints machine-readable output. Run the tests with
`.\.venv\Scripts\python -m pip install -e ".\tools\e2ee-audit[test]"` and then `.\.venv\Scripts\python -m pytest tools\e2ee-audit`.

### Show it to someone (temporary public link)

```powershell
.\scripts\share.ps1          # prints https://<random>.trycloudflare.com
.\scripts\share.ps1 -Stop    # back to local-only
```

This uses a free Cloudflare quick tunnel: no account, no domain, no open ports on your router. The link is HTTPS,
so login tokens are not exposed to the network the way they are on plain HTTP (Proof 2). HTTPS ends at Cloudflare,
though: Cloudflare itself can see passwords at login, tokens and metadata, but still not the text of encrypted
messages, which the browser encrypts before sending. It works only while this computer is on,
and the address changes every time. Only the app and the Matrix client API go through it: PostgreSQL and Synapse's
admin API stay unreachable, and registration is still closed. Hand out a demo login only to people you trust,
and stop sharing afterwards.

To stop the stand: `docker compose down`. To delete everything, including messages and keys:
`docker compose down -v` and remove the `data` folder.

## Repository layout

```
compose.yaml              the stand: Synapse, PostgreSQL, Element Web (127.0.0.1 only)
synapse/override.yaml     server settings: Postgres, no registration, no federation
postgres/                 init/ creates the audit_ro role; audit-grants.sql lists what it may read
element/                  Element config, theme, icon, nginx template
scripts/                  setup.ps1, create-users.ps1, share.ps1 (temporary public link)
tools/e2ee-audit/         the audit tool and its tests
docs/                     the experiments and their results; index.html is the project page
```

## Limits and honest notes

- This is a **local demo**, not a production server: no backups, one machine, and the server is named
  `localhost` (user ids look like `@bob:localhost`, and a Matrix server name cannot be changed later). Every
  port is bound to `127.0.0.1` (PostgreSQL's port is open only for the audit tool). Do not change those
  bindings: without TLS, anyone on the path gets login tokens (see Proof 2). To show it to someone, use
  `scripts\share.ps1`, which adds HTTPS. A real public server would need its own domain, TLS and updates.
- `e2ee-audit` reads Synapse's internal tables, which are not a stable API. It is checked against
  Synapse v1.167.0; another version may need its queries updated.
- "Encrypted" in the audit means message bodies are stored only as Megolm ciphertext. It says nothing
  about metadata, and the tool prints that next to every result.
- The EncryptedChat theme depends on class names in Element v1.12.36 and needs re-checking after an upgrade.
