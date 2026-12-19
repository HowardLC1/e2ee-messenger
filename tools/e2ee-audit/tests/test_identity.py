from e2ee_audit.identity import Trust, build_identity_report

BOB = "@bob:localhost"
ALICE = "@alice:localhost"

# (user_id, keytype, stream_id, key_id): one row per cross-signing key ever uploaded
OLD_MASTER = (BOB, "master", 5, "ed25519:oldmaster")
OLD_SSK = (BOB, "self_signing", 6, "ed25519:oldssk")
NEW_MASTER = (BOB, "master", 11, "ed25519:newmaster")
NEW_SSK = (BOB, "self_signing", 12, "ed25519:newssk")


def device(device_id, name="Chrome", last_seen=1_700_000_000_000, user=BOB):
    return (user, device_id, name, last_seen)


def only(users, user_id=BOB):
    [u] = [u for u in users if u.user_id == user_id]
    return u


def test_device_signed_by_current_identity_is_verified_and_clean():
    users = build_identity_report(
        keys=[OLD_MASTER, OLD_SSK],
        devices=[device("PHONE")],
        signatures=[(BOB, "PHONE", "ed25519:oldssk")],
    )
    bob = only(users)
    assert bob.resets == 0
    assert [d.trust for d in bob.devices] == [Trust.VERIFIED]
    assert not bob.warning


def test_second_master_key_is_an_identity_reset():
    bob = only(build_identity_report([OLD_MASTER, OLD_SSK, NEW_MASTER, NEW_SSK], [], []))
    assert bob.master_keys == 2
    assert bob.resets == 1
    assert bob.warning


def test_proof_3_after_the_reset():
    # The real phone was verified by bob's old identity; the attacker's device by the new one.
    bob = only(
        build_identity_report(
            keys=[OLD_MASTER, OLD_SSK, NEW_MASTER, NEW_SSK],
            devices=[device("PHONE"), device("ATTACKER")],
            signatures=[(BOB, "PHONE", "ed25519:oldssk"), (BOB, "ATTACKER", "ed25519:newssk")],
        )
    )
    trust = {d.device_id: d.trust for d in bob.devices}
    assert trust == {"PHONE": Trust.PREVIOUS_IDENTITY, "ATTACKER": Trust.VERIFIED}


def test_device_without_signature_is_unverified():
    bob = only(build_identity_report([OLD_MASTER, OLD_SSK], [device("API")], []))
    assert bob.devices[0].trust is Trust.UNVERIFIED
    assert bob.warning


def test_user_without_cross_signing_has_only_unverified_devices():
    bob = only(build_identity_report([], [device("A"), device("B")], []))
    assert bob.master_keys == 0 and bob.resets == 0
    assert {d.trust for d in bob.devices} == {Trust.UNVERIFIED}


def test_only_the_owners_own_signing_keys_count():
    # A signature with a key that is not one of bob's self-signing keys proves nothing.
    bob = only(
        build_identity_report(
            keys=[OLD_MASTER, OLD_SSK, (ALICE, "self_signing", 3, "ed25519:alicessk")],
            devices=[device("PHONE")],
            signatures=[(BOB, "PHONE", "ed25519:alicessk"), (BOB, "PHONE", "ed25519:oldmaster")],
        )
    )
    assert bob.devices[0].trust is Trust.UNVERIFIED


def test_users_with_warnings_come_first_and_devices_are_ordered():
    users = build_identity_report(
        keys=[(ALICE, "master", 1, "ed25519:am"), (ALICE, "self_signing", 2, "ed25519:as"), OLD_MASTER, NEW_MASTER],
        devices=[device("Z", user=ALICE), device("A", user=ALICE)],
        signatures=[(ALICE, "Z", "ed25519:as"), (ALICE, "A", "ed25519:as")],
    )
    assert [u.user_id for u in users] == [BOB, ALICE]
    assert [d.device_id for d in only(users, ALICE).devices] == ["A", "Z"]
