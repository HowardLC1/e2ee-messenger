-- What the audit_ro role may read: exactly the tables e2ee-audit and the proofs in docs/ query.
-- Applied by scripts/setup.ps1 after Synapse is up, because Synapse creates its tables on
-- first start, after postgres/init/ has already run. Idempotent: safe to run on every setup.
--
-- Least privilege, found the hard way: with pg_read_all_data this "read-only" role could read
-- access_tokens, which Synapse stores in plain text, and one token is a full login as that user.
-- Not granted, on purpose: access_tokens, refresh_tokens, users (password hashes),
-- e2e_room_keys (key backups), device_inbox (to-device messages), and everything else.

\set ON_ERROR_STOP on

-- Stands created before this file existed gave the role every table through pg_read_all_data.
-- On every later run the role no longer has it, and Postgres warns about that; the warning is muted.
SET client_min_messages = error;
REVOKE pg_read_all_data FROM audit_ro;
RESET client_min_messages;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM audit_ro;

GRANT SELECT ON
    room_stats_state,       -- room names               (e2ee-audit)
    current_state_events,   -- current encryption state  (e2ee-audit)
    events,                 -- event type, sender, time  (e2ee-audit, Proof 1)
    event_json,             -- event bodies / ciphertext (e2ee-audit, Proof 1)
    devices,                -- a user's devices          (e2ee-audit --identity, Proof 3)
    -- Public keys and signatures only, no secrets: what --identity needs to spot identity resets.
    e2e_cross_signing_keys,         -- every master / self-signing key ever uploaded
    e2e_cross_signing_signatures    -- which of those keys signed which device
TO audit_ro;
