# Proof 2: what someone intercepting the traffic sees

**Question.** If an attacker records every byte between the app and the server, can they read the messages?
**Answer, observed on this stand:** not the encrypted ones. But on plain HTTP they get something else
that matters a lot: the login tokens.

Recorded on 2026-12-14, same stand and versions as [Proof 1](01-database.md).

## Why the stand uses plain HTTP

On purpose. With HTTPS the capture would show only TLS records, and you could not tell whether the
*messages themselves* are encrypted or just the connection. Plain HTTP removes TLS from the picture, so
anything private that still shows up in the capture is protected by nothing at all.
A real deployment must use HTTPS (see the last section for why).

## How the capture was made

No Wireshark install needed: `tcpdump` runs in a throwaway container that shares the Synapse
container's network, so it sees every request the server receives.

```powershell
docker run -d --name ec-capture --rm --net container:encryptedchat-synapse-1 `
  -v "${PWD}\capture:/cap" alpine:latest `
  sh -c "apk add -q tcpdump && tcpdump -i any -U -s0 -w /cap/synapse.pcap 'tcp port 8008'"
```

While it ran, two messages with unique "canary" words were sent:

| Room | Sent from | Message |
|---|---|---|
| `secret plans` (encrypted) | Element in the browser | `The vault password is Zebra-Orchid-42` |
| `lobby` (not encrypted) | the HTTP API | `Plaintext canary: Pelican-Velvet-77` |

Then `docker stop ec-capture` ended the capture (135 251 bytes).
Capture files (`*.pcap`) are git-ignored: they contain live login tokens.

## What the capture contains

Count of each string in the raw capture:

| String | Found | Meaning |
|---|---|---|
| `Zebra-Orchid-42` | **0** | the encrypted message's text never crossed the wire |
| `Pelican-Velvet-77` | **2** | the unencrypted message, once when sent and once when the server delivered it back |
| `m.room.encrypted` | 5 | the encrypted message *was* sent, as this event type |
| `"ciphertext"` | 2 | its Megolm ciphertext, on the way in and on the way out |
| `Authorization: Bearer` | **43** | every request carries the user's access token in clear text |

The browser encrypted the message before it left; the server only ever received and forwarded ciphertext.
Open `synapse.pcap` in Wireshark and follow the HTTP stream of the `PUT .../send/m.room.encrypted/...` request
to see the same thing with your own eyes.

## The finding that matters: tokens

An attacker on this network gets alice's **access token** 43 times. With it they can act as alice:
read her room list and the metadata in it, send messages in her name, join rooms.

What the token does *not* give them is the old messages' text: those need the Megolm keys, which live only on
alice's devices. If the attacker tries to get keys by adding a device to her account, alice's other devices show it
as an unverified session.

So the two layers do different jobs, and you need both:

| Layer | Protects against | On this stand |
|---|---|---|
| **TLS (HTTPS)** | anyone on the network reading tokens, metadata, unencrypted rooms | off, on purpose, to show the next row on its own |
| **End-to-end encryption** | the server, and anyone who gets past TLS, reading message text | on, and the capture shows it working |

## Conclusion

End-to-end encryption held: the encrypted message's text is absent from the traffic.
It is not a replacement for HTTPS. Without TLS, an eavesdropper can take over the session and see all
the metadata, even though they still cannot decrypt the messages.
