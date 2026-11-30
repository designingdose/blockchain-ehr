-- Per-user Fabric identities held by the backend signer.
-- The private key is NEVER stored in plaintext: it is AES-256-GCM encrypted with a per-row data key,
-- and that data key is wrapped by a key-encryption key (KEK) that lives outside the database
-- (environment today; KMS/Vault/HSM in production). The certificate is public and stored as-is.
CREATE TABLE IF NOT EXISTS fabric_identities (
    enrollment_id         VARCHAR(255) PRIMARY KEY,
    msp_id                VARCHAR(100) NOT NULL,
    certificate_pem       TEXT         NOT NULL,
    encrypted_private_key TEXT         NOT NULL,
    wrapped_dek           TEXT         NOT NULL,
    kek_id                VARCHAR(100) NOT NULL,
    created_at            TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    rotated_at            TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_fabric_identities_kek ON fabric_identities(kek_id);
