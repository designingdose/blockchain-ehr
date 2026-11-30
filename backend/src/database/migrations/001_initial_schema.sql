-- PostgreSQL Schema for Enterprise EHR

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Users table (Fabric Identity & Public Key registry)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    enrollment_id VARCHAR(128) UNIQUE NOT NULL,
    msp_id VARCHAR(64) NOT NULL,
    role VARCHAR(32) NOT NULL,
    public_key TEXT NOT NULL,
    is_verified BOOLEAN DEFAULT FALSE,
    full_name VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_enrollment ON users(enrollment_id);
CREATE INDEX IF NOT EXISTS idx_users_role_verified ON users(role, is_verified);

-- 2. Medical Records Metadata
CREATE TABLE IF NOT EXISTS medical_records (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    record_id VARCHAR(128) UNIQUE NOT NULL,
    patient_enrollment_id VARCHAR(128) NOT NULL REFERENCES users(enrollment_id) ON DELETE CASCADE,
    creator_enrollment_id VARCHAR(128) NOT NULL,
    record_type VARCHAR(64) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    ipfs_cid VARCHAR(255) NOT NULL,
    file_hash VARCHAR(64) NOT NULL,
    file_size_bytes BIGINT,
    mime_type VARCHAR(100),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_records_patient ON medical_records(patient_enrollment_id);
CREATE INDEX IF NOT EXISTS idx_records_record_id ON medical_records(record_id);

-- 3. Record Access Keys (Hybrid Envelope Encryption Key Grants)
CREATE TABLE IF NOT EXISTS record_access_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    record_id VARCHAR(128) NOT NULL REFERENCES medical_records(record_id) ON DELETE CASCADE,
    grantee_enrollment_id VARCHAR(128) NOT NULL REFERENCES users(enrollment_id) ON DELETE CASCADE,
    encrypted_symmetric_key TEXT NOT NULL,
    iv VARCHAR(64) NOT NULL,
    auth_tag VARCHAR(64) NOT NULL,
    status VARCHAR(32) DEFAULT 'ACTIVE',
    expires_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_record_grantee UNIQUE (record_id, grantee_enrollment_id)
);

CREATE INDEX IF NOT EXISTS idx_grants_grantee_status ON record_access_keys(grantee_enrollment_id, status);

-- 4. Audit Logs (Synchronized from Fabric Chaincode Events + Ledger History)
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    tx_id VARCHAR(128) NOT NULL,
    block_number BIGINT,
    record_id VARCHAR(128) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    actor_enrollment_id VARCHAR(128) NOT NULL,
    actor_msp_id VARCHAR(64) NOT NULL,
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    details JSONB,
    synced_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_record_timestamp ON audit_logs(record_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_enrollment_id);
