# Project Architecture & Security Rules (Hyperledger Fabric EHR)

## Core Stack
- **Permissioned Blockchain:** Hyperledger Fabric v2.5+ (Raft ordering service, CouchDB state database)
- **Chaincode (Smart Contracts):** TypeScript (`fabric-contract-api`) packaged as Chaincode-as-a-Service (CCaaS) for seamless Kubernetes/Cloud deployment
- **Identity & Access:** Fabric CA (X.509 Certificates + MSP IDs: `HospitalOrgMSP`, `PatientOrgMSP`)
- **Backend Gateway:** Node.js (Express/Fastify) + TypeScript + `@hyperledger/fabric-gateway` + PostgreSQL
- **Off-Chain Storage:** IPFS (local Kubo node for dev, Pinata/AWS S3-compatible interface for cloud)
- **Frontend:** Next.js (App Router) + TypeScript + Tailwind CSS + Shadcn/UI
- **Infrastructure:** Docker Compose for local development and cloud migration (AWS EKS / AWS Managed Blockchain)

## Strict Security & Privacy Invariants
1. **Zero Plaintext Medical Data On-Chain:** Never store raw medical files, patient names, or unencrypted metadata in the Fabric world state. Store ONLY IPFS CIDs, SHA-256 file hashes, MSP/Enrollment IDs, and access states.
2. **Attribute-Based Access Control (ABAC) in Chaincode:** Enforce role checks inside chaincode using `ctx.clientIdentity.getAttributeValue('role')` (e.g., `patient`, `doctor`, `admin`) and `ctx.clientIdentity.getID()`.
3. **Hybrid Envelope Encryption:** Encrypt all medical files with a unique per-file **AES-256-GCM** key + 16-byte IV. Wrap (encrypt) the AES key using each authorized user's **RSA-2048-OAEP** public key.
4. **Protected Server-Side Signing Identities:** The backend signs Fabric transactions on behalf of users with per-user X.509 identities (decision: backend signer). Fabric private keys must never be stored in plaintext in PostgreSQL, logs or responses. They are envelope-encrypted (AES-256-GCM data key per identity, wrapped by a key-encryption key held outside the database: env var in dev, KMS/HSM in production) and decrypted only in memory while signing. Users' RSA file-key private keys stay client-side (Web Crypto + IndexedDB), so the server can sign as a user but can never decrypt medical files. The backend signs only for the authenticated caller (invariant 6).
5. **Verification Loop:** After implementing any module, write and run unit/integration tests (`npm test` in `/chaincode`, `/backend`, and `npm run build` in `/frontend`) before moving to the next phase.
6. **Authenticated API, No Passwords:** Every route except `enroll`, `challenge` and `login` requires a short-lived bearer session. Login is challenge-response: the server issues a single-use challenge, the browser signs it with its non-extractable ECDSA P-256 key (kept in IndexedDB), the server verifies against the registered public key. The caller's identity comes only from the verified session, never from request bodies, query strings or headers. Role and verification status are read from the database on every request, not from the token.
