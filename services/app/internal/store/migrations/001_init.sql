-- Data-minimized identity schema: stores pseudonymous bindings and minimal
-- verified attributes rather than raw government ID documents.

CREATE TABLE IF NOT EXISTS users (
    id                UUID PRIMARY KEY,
    subject_hash      TEXT NOT NULL UNIQUE,
    display_name      TEXT NOT NULL,
    credential_format TEXT NOT NULL,
    credential_type   TEXT NOT NULL,
    verified_issuer   TEXT NOT NULL,
    age_over_18       BOOLEAN,
    verified_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS passkeys (
    credential_id    BYTEA PRIMARY KEY,
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key       BYTEA NOT NULL,
    attestation_type TEXT NOT NULL DEFAULT '',
    transports       TEXT[] NOT NULL DEFAULT '{}',
    aaguid           BYTEA NOT NULL DEFAULT '\x'::bytea,
    sign_count       BIGINT NOT NULL DEFAULT 0,
    clone_warning    BOOLEAN NOT NULL DEFAULT FALSE,
    backup_eligible  BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state     BOOLEAN NOT NULL DEFAULT FALSE,
    label            TEXT NOT NULL DEFAULT 'Passkey',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_passkeys_user_id ON passkeys(user_id);

-- Non-PII audit log of verification outcomes.
CREATE TABLE IF NOT EXISTS verification_audit (
    id             BIGSERIAL PRIMARY KEY,
    session_id     TEXT NOT NULL,
    user_id        UUID REFERENCES users(id) ON DELETE SET NULL,
    preset         TEXT NOT NULL,
    status         TEXT NOT NULL,
    policy_passed  BOOLEAN NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_verification_audit_created_at ON verification_audit(created_at DESC);

-- Ephemeral state in UNLOGGED tables: zero WAL overhead (friendly to wal_level=logical
-- and pg_squeeze), no extra Redis/Valkey container required.

CREATE UNLOGGED TABLE IF NOT EXISTS oid4vp_flows (
    flow_id             TEXT PRIMARY KEY,
    verifier_session_id TEXT NOT NULL,
    authorization_url   TEXT NOT NULL,
    preset              TEXT NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oid4vp_flows_expires_at ON oid4vp_flows(expires_at);

CREATE UNLOGGED TABLE IF NOT EXISTS webauthn_challenges (
    ref          TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    session_data BYTEA NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires_at ON webauthn_challenges(expires_at);

CREATE UNLOGGED TABLE IF NOT EXISTS user_sessions (
    token      TEXT PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    method     TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions(expires_at);
