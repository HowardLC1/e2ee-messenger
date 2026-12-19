"""Pure logic: what the server can tell about each user's identity and devices. No I/O here.

Matrix cross-signing, as the server stores it:
  - a user's identity is their *master* key; resetting the identity (Proof 3) uploads a new one,
    and Synapse keeps every master key ever uploaded, so more than one means a reset;
  - the master key signs a *self-signing* key, which signs each device the user has verified;
  - a device signed by the current self-signing key is vouched for by the user's identity today.
    One signed only by an earlier self-signing key was verified by an identity that has since been
    replaced: after an attack like Proof 3, that is the real owner's device.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum

MASTER = "master"
SELF_SIGNING = "self_signing"


class Trust(str, Enum):
    VERIFIED = "verified"  # signed by the user's current self-signing key
    PREVIOUS_IDENTITY = "previous_identity"  # signed only by a self-signing key from before a reset
    UNVERIFIED = "unverified"  # never signed by any of the user's self-signing keys


@dataclass(frozen=True)
class DeviceTrust:
    device_id: str
    display_name: str | None
    last_seen_ms: int | None
    trust: Trust


@dataclass(frozen=True)
class UserIdentity:
    user_id: str
    master_keys: int
    devices: tuple[DeviceTrust, ...]

    @property
    def resets(self) -> int:
        return max(self.master_keys - 1, 0)

    @property
    def warning(self) -> bool:
        return self.resets > 0 or any(d.trust is not Trust.VERIFIED for d in self.devices)


def build_identity_report(
    keys: Iterable[tuple[str, str, int, str]],
    devices: Iterable[tuple[str, str, str | None, int | None]],
    signatures: Iterable[tuple[str, str, str]],
) -> list[UserIdentity]:
    """One entry per user, users with warnings first.

    keys:       (user_id, keytype, stream_id, key_id) for every master / self-signing key uploaded
    devices:    (user_id, device_id, display_name, last_seen_ms), the user's visible devices
    signatures: (user_id, device_id, key_id), a user's own key signing one of their devices
    """
    master_keys: dict[str, int] = {}
    self_signing: dict[str, list[tuple[int, str]]] = {}
    for user_id, keytype, stream_id, key_id in keys:
        if keytype == MASTER:
            master_keys[user_id] = master_keys.get(user_id, 0) + 1
        elif keytype == SELF_SIGNING:
            self_signing.setdefault(user_id, []).append((stream_id, key_id))

    signed_by: dict[tuple[str, str], set[str]] = {}
    for user_id, device_id, key_id in signatures:
        signed_by.setdefault((user_id, device_id), set()).add(key_id)

    by_user: dict[str, list[DeviceTrust]] = {}
    for user_id, device_id, name, last_seen in devices:
        ssks = sorted(self_signing.get(user_id, []))  # oldest first, by stream position
        current = {ssks[-1][1]} if ssks else set()
        previous = {key_id for _, key_id in ssks[:-1]}
        keys_used = signed_by.get((user_id, device_id), set())
        if keys_used & current:
            trust = Trust.VERIFIED
        elif keys_used & previous:
            trust = Trust.PREVIOUS_IDENTITY
        else:
            trust = Trust.UNVERIFIED
        by_user.setdefault(user_id, []).append(DeviceTrust(device_id, name, last_seen, trust))

    users = [
        UserIdentity(
            user_id=user_id,
            master_keys=master_keys.get(user_id, 0),
            devices=tuple(sorted(by_user.get(user_id, []), key=lambda d: d.device_id)),
        )
        for user_id in set(master_keys) | set(by_user)
    ]
    return sorted(users, key=lambda u: (not u.warning, u.user_id))
