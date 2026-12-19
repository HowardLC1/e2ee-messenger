# Proof 3: what someone who logs in as you on a new device sees

**Question.** An attacker gets bob's password (phishing, a reused password, or the server admin
resetting it) and logs in as bob from their own device. Can they read bob's encrypted chat?
**Answer, observed on this stand:** not the messages sent *before* they logged in. Messages sent *after*,
yes, if the other person ignores the warning Element shows. Encryption protects the past; for the future,
it depends on people checking who they talk to.

Recorded on 2026-12-15, same stand and versions as [Proof 1](01-database.md).

## Setup

Three browser profiles that share nothing (separate storage, so separate encryption keys):

| Profile | Who | Device |
|---|---|---|
| default | alice | her laptop |
| `bob-phone` | bob | his real device |
| `attacker` | the attacker, logged in as bob with bob's password | a new device |

In the encrypted room *secret plans*, alice invited bob, bob joined from his phone, and alice sent:

> Bob, the new code word is **Heron-Silver-58**

bob's phone shows it in plain text, because alice's app encrypted the message key for each of bob's devices
it knew about, and that was only his phone:

![bob's phone reads alice's message](img/bob-phone.png)

## Step 1: the attacker logs in

Element does not just open the chats. A new device has to be confirmed from another of bob's devices or with
a recovery key:

![new device asks to be confirmed](img/attacker-verify.png)

The attacker has neither. Element offers one way out, "reset your digital identity", and warns what it costs:
*"You will lose the message history that is stored only on the server."*

## Step 2: the attacker skips the app and asks the server directly

An attacker does not have to use Element. With bob's password they can log in over the API and ask the
server for everything bob is entitled to (`/sync`). The server hands it over, since bob is a member of the room:

```
new device id: ALYNVZDPII
timeline event types: m.room.member=3, ..., m.room.encryption=1, m.room.encrypted=1
'Heron-Silver-58' in sync response: 0
last encrypted event: sender=@alice:localhost algorithm=m.megolm.v1.aes-sha2 ciphertext=AwgAEsAB0Mbm5hLWuDidnzCkKQSc...
room keys delivered to this device: 0
```

The attacker gets the message, but only as ciphertext. The key to it was sent only to bob's phone,
encrypted for that phone, and the server never had it.

## Step 3: the attacker resets bob's identity

With the password, the reset goes through. The attacker's device is now "bob" as far as the app is concerned.
Then alice sends another message:

> Meeting moved to 9, code **Ibis-Amber-63**

The attacker's screen:

![attacker: old message unreadable, new one readable](img/attacker-future.png)

- *Heron-Silver-58*, sent before the attacker logged in: **"Unable to decrypt message"**, still.
- *Ibis-Amber-63*, sent after: **readable.** alice's app saw a new device for bob and shared the key with it.

## What alice saw

Before she sent the second message, alice's app showed this above the message box:

![alice is warned that bob's identity was reset](img/alice-warning.png)

> *The digital identity of bob (@bob:localhost) has been reset.*

That warning is the whole defence here. If alice had stopped and asked bob in person or on another channel,
she would have learned that bob did not reset anything, and not sent the code.

## What the server saw

The server knows bob suddenly has more devices, and when each was used (from the `devices` table, read as `audit_ro`):

```
 device_id  |           display_name            |      last_seen
------------+-----------------------------------+---------------------
 ALYNVZDPII | attacker-api                      | 2026-12-14 19:15:27
 TDAFJICTVQ | localhost:8080: Chrome на Windows | 2026-12-14 19:16:11
 KSEBHWXQWG | localhost:8080: Chrome на Windows | 2026-12-14 19:17:11
```

(Times are UTC. The two other rows bob has, without a name, are the logins made by `create-users.ps1`.)
Searching the whole database for either code word still finds nothing: `Heron-Silver` 0 rows,
`Ibis-Amber` 0 rows. `e2ee-audit` still reports the room as `encrypted`.

### Detecting it from the server: `e2ee-audit --identity`

Added on 2026-12-19. The server cannot read the messages, but it does store everyone's public
cross-signing keys, and it keeps every master key ever uploaded. So it can see that bob's identity was
replaced, and which of his devices each identity vouched for. Run on this stand afterwards:

```
USER                RESETS  VERIFIED  PREVIOUS_ID  UNVERIFIED
@alice:localhost    1       1         1            2
@bob:localhost      1       1         1            5

WARNING @bob:localhost: identity reset 1 time (a new master key was uploaded)
WARNING @bob:localhost: device TDAFJICTVQ (localhost:8080: Chrome на Windows) is verified only by a previous identity
...
```

That is the attack, seen from the server: one reset, and bob's real phone (`TDAFJICTVQ`) left verified only by
the identity that was replaced, while the attacker's session (`KSEBHWXQWG`) is the one device the new identity
vouches for. The five unverified devices are API and tunnel logins that never took part in verification.

alice shows a reset too, and that one was harmless: it is her own fresh login after losing her browser
session (the side effect below). The two look the same from the server, which is why the tool says it
*cannot tell who* reset an identity and leaves the question to a person, through another channel.

## A side effect I did not plan

During the experiment the browser restarted and alice's old session was gone. She logged in again, and her
**own** earlier messages showed "Unable to decrypt message" for her too (visible at the top of the screenshot
above). The keys lived only in that browser, and no key backup had been set up. The same property that keeps
the attacker out also locks out the owner who loses every device. Element's recovery key (encrypted key backup)
exists for exactly this, and its absence is why "use your recovery key" was greyed out in step 1.

## Conclusions

| An attacker with bob's password... | Result |
|---|---|
| reads messages sent before they logged in | **no** |
| gets those messages from the server over the API | yes, as ciphertext, with 0 keys |
| reads messages sent after they reset bob's identity | **yes**, unless alice heeds the warning |
| stays invisible | no: alice is warned, and the server records the new devices |

What protects users in practice:

1. **Verify contacts** (compare emoji or scan a code, in person) and treat "identity was reset" as an alarm.
2. **Set up a recovery key,** or losing your devices means losing your history.
3. **A strong, unique password,** because it is still the way in to *future* messages.
