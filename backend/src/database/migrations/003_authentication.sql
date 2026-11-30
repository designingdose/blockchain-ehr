-- Challenge-response authentication.
-- Users register an ECDSA P-256 *signing* public key (the private key never leaves the browser).
-- Login = server issues a single-use challenge, the browser signs it, the server verifies and opens a session.

ALTER TABLE users ADD COLUMN IF NOT EXISTS signing_public_key TEXT;

CREATE TABLE IF NOT EXISTS auth_challenges (
    id            VARCHAR(64) PRIMARY KEY,
    enrollment_id VARCHAR(128) NOT NULL,
    nonce         VARCHAR(128) NOT NULL,
    expires_at    TIMESTAMP WITH TIME ZONE NOT NULL,
    consumed_at   TIMESTAMP WITH TIME ZONE,
    created_at    TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_auth_challenges_expires ON auth_challenges(expires_at);

CREATE TABLE IF NOT EXISTS auth_sessions (
    sid           VARCHAR(64) PRIMARY KEY,
    enrollment_id VARCHAR(128) NOT NULL REFERENCES users(enrollment_id) ON DELETE CASCADE,
    expires_at    TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked_at    TIMESTAMP WITH TIME ZONE,
    created_at    TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(enrollment_id);
