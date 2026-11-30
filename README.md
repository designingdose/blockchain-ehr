# Enterprise Electronic Health Record (EHR) System on Hyperledger Fabric v2.5

An enterprise-grade, cloud-ready Electronic Health Record (EHR) platform built with permissioned blockchain verification, Attribute-Based Access Control (ABAC), IPFS decentralized storage, and client-side hybrid envelope encryption.

---

## Architecture Overview

```
                                      Next.js 14 Frontend
                                   (Web Crypto API in Browser)
                     ┌───────────────────────────┼───────────────────────────┐
                     │                           │                           │
              Patient Portal               Doctor Portal                Admin Portal
         (AES-256-GCM / RSA-OAEP)     (Ledger Hash Verification)     (Verification Queue)
                     └───────────────────────────┬───────────────────────────┘
                                                 │ HTTP / JSON
                                                 ▼
                                     Node.js Gateway Backend
                                    (Express + Fabric Gateway)
                                ┌────────────────┴────────────────┐
                                │                                 │
                                ▼                                 ▼
                         PostgreSQL 16                     IPFS Kubo Node
                    (Metadata & Audit Logs)            (Encrypted Ciphertext)
                                │
                                ▼ gRPC
                    Hyperledger Fabric v2.5 Channel: ehr-channel
                     ┌───────────────────┴───────────────────┐
                     ▼                                       ▼
             HospitalOrgMSP (peer0)                  PatientOrgMSP (peer0)
              ca-hospital (port 7054)                 ca-patient (port 8054)
             CouchDB (port 5984)                     CouchDB (port 7984)
                     └───────────────────┬───────────────────┘
                                         ▼
                                Raft Orderer Node
                             (orderer.example.com:7050)
                                         │
                                         ▼
                            CCaaS Chaincode (:9999)
                        (EHRContract with ehrAccessPDC)
```

---

## Monorepo Structure

- `/network`: Fabric v2.5 multi-org Docker Compose configurations, Fabric CAs, CouchDB state DBs, Raft orderer, PostgreSQL 16, IPFS Kubo, and connection profiles.
- `/chaincode`: TypeScript smart contract (`fabric-contract-api`) packaged as Chaincode-as-a-Service (CCaaS), with unit tests enforcing ABAC and ledger history auditability.
- `/backend`: Node.js Express server with `@hyperledger/fabric-gateway`, `fabric-ca-client`, PostgreSQL migrations, and real-time chaincode event synchronization.
- `/frontend`: Next.js 14 App Router dashboard with client-side Web Crypto (RSA-2048-OAEP & AES-256-GCM), IndexedDB private key storage, and role-based portals.

---

## Security & Privacy Invariants

1. **Zero Plaintext Medical Data On-Chain:** The Fabric world state stores only IPFS CIDs, SHA-256 file hashes, MSP enrollment IDs, and access grant status.
2. **Attribute-Based Access Control (ABAC):** Roles (`doctor`, `patient`, `admin`) and verification status (`verified=true`) are embedded into X.509 certificates by the Fabric CA and checked by the chaincode via `ctx.clientIdentity`. Doctor verification re-issues the certificate with `verified=true`.
3. **Hybrid Envelope Encryption:** Medical files are encrypted client-side using unique AES-256-GCM symmetric keys. The AES key is wrapped with the authorized recipient's RSA-2048-OAEP public key.
4. **Protected Server-Side Signing Identities:** The backend signs Fabric transactions with each user's own X.509 identity (role and verification status in the certificate), so the ledger records the real caller. Signing keys are envelope-encrypted at rest (per-identity AES-256-GCM data key wrapped by a KEK kept outside PostgreSQL; KMS/HSM in production) and are only decrypted in memory while signing. Users' RSA file-encryption private keys never leave the browser (IndexedDB), so the server can act for a user on the ledger but cannot decrypt their medical files.
5. **Challenge-Response Authentication:** No passwords. At enrollment the browser generates an ECDSA P-256 login key (non-extractable, stored in IndexedDB) and registers its public key. To sign in, the server issues a single-use challenge bound to the user, this service and a short expiry; the browser signs it; the server verifies it and opens a short-lived server-side session. Every API route except enroll/challenge/login requires that session, and the caller's identity comes only from it.
6. **Tamper-Proof Ledger Audit:** Fabric's native `getHistoryForKey` is combined with synchronized event logs to maintain an immutable record view and access grant audit trail.

---

## Quickstart & Verification

### 1. Chaincode Verification
```bash
cd chaincode
npm test
npm run build
```

### 2. Backend Verification
```bash
cd backend
npm test
npm run build
```

### 3. Frontend Verification
```bash
cd frontend
npm run build
```

### 4. Configuration

Copy `backend/.env.example` to `backend/.env` and set at least `IDENTITY_KEK` and `AUTH_JWT_SECRET` (the file shows how to generate them).
For a throw-away demo without the Fabric network, set `ALLOW_MOCKS=true` (nothing is persisted or written to a ledger).
Admin identities can only be created with the operator's `ADMIN_BOOTSTRAP_TOKEN` (unless mocks are on).

### 5. Running the Full Stack Locally

1. **Start the Fabric network and infrastructure** (needs only Docker; see `network/README.md`):
   ```bash
   cd network && ./network.sh up      # CAs, identities, orderer, peers, channel, chaincode, Postgres, IPFS
   ./network.sh smoke                 # optional: end-to-end access-control test on the real peers
   ```
2. **Start Backend Gateway** (set `FABRIC_LIVE_ENABLED=true` in `backend/.env` to use the network):
   ```bash
   cd backend && npm run dev
   ```
3. **Start Frontend Dashboard:**
   ```bash
   cd frontend && npm run dev
   ```
   Open `http://localhost:3000` in your browser.
