# Cumulative changes: hardening + backend signer + authentication + Fabric network bootstrap

Verified in a sandbox: chaincode 39/39 tests, backend 122/122 tests (88.7% statements), `tsc` clean for
chaincode, backend and frontend. NOT run: Docker and therefore the Fabric network, CAs and peers (the network scripts were exercised only against a
fake `docker` that emulates the tools: paths, ordering, layout and the smoke-test logic are checked, real Fabric behaviour
is not), PostgreSQL (the SQL migrations were never executed against a real database), `next build` (the SWC compiler in your zip is Windows-only and the sandbox has
no network), and nothing was exercised in a real browser. Run `npm run build` in `frontend/` yourself.

## How to apply
Copy this archive's folders over the same paths in your project (they are project-relative), or from the
project root run `patch -p1 < cumulative.patch` against your ORIGINAL upload. Then:
`cd backend && npm install && npm test`, `cd chaincode && npm test`, `cd frontend && npm run build`.
Start the network with `cd network && ./network.sh up`. Copy `backend/.env.example` to `backend/.env` and set at least `IDENTITY_KEK` and `AUTH_JWT_SECRET`
(the file shows how to generate them), or set `ALLOW_MOCKS=true` for a throw-away demo.

## Authentication (this release)
Challenge-response login, no passwords:
1. **Enroll:** the browser generates an RSA-OAEP key (file keys) and an **ECDSA P-256 login key whose private
   half is non-extractable**, sends only public keys, and stores the private keys in IndexedDB *after* the
   server accepts the enrollment (a rejected or duplicate enrollment can no longer overwrite existing keys).
2. **Challenge:** `POST /api/auth/challenge` returns a single-use challenge (id, 256-bit nonce, expiry 60 s,
   audience). Unknown users get an identical-looking decoy, so IDs cannot be enumerated.
3. **Sign:** the browser signs `EHR-LOGIN-v1 \n id \n nonce \n enrollmentId \n audience \n expiresAt` (domain
   separated; bound to user, service and time). A contract test runs the real frontend crypto against the backend.
4. **Login:** `POST /api/auth/login` consumes the challenge *before* checking the signature (one attempt per
   challenge, no replay), verifies ECDSA/SHA-256, creates a server-side session and returns an HS256 token
   (default 15 min). The token is kept in memory only; the browser silently signs a new challenge when it expires.
5. **Every other route** needs `Authorization: Bearer`. Identity, role and verification state come from the
   session and database, never from the request. Logout revokes the session; verifying a doctor revokes their
   sessions so privileges refresh.

| Area | Change |
|---|---|
| Authorization | Patients: own records only. Verified doctors: only records with an active, unexpired grant (listing, reading, audit). Verified admins: listing, audit, verify doctors. Grant/revoke: owning patient only; grantee must be an enrolled doctor; expiry validated. Admins cannot upload or decrypt |
| Hardening | Per-IP rate limiting on enroll/challenge/login, CORS allow-list, `no-store` + `nosniff`, no `X-Powered-By`, strict HS256 JWT (rejects `alg:none`, wrong audience/issuer, tampering, expiry), public profiles whitelisted (login keys never returned), production requires `AUTH_JWT_SECRET` |
| Live mode | `FABRIC_LIVE_ENABLED` now requires a strong `AUTH_JWT_SECRET` (the old `UNSAFE_LIVE_WITHOUT_AUTH` override is gone) |
| Frontend | New Sign-in modal, key store v2, session manager with silent refresh and 401 retry, API client that never sends caller identity, navbar shows your server-verified role (the role tabs that let anyone open any portal are gone), inline errors instead of alerts, admin bootstrap-token field |
| DB | `003_authentication.sql`: `users.signing_public_key`, `auth_challenges`, `auth_sessions` |


## Fabric network bootstrap (this release): `cd network && ./network.sh up`
| Problem found in the analysis | Fix |
|---|---|
| Peers/orderer never enrolled, no MSP/TLS material, no NodeOUs | `registerEnroll.sh`: per org CA admin, node MSP + TLS (CA `tls` profile), org Admin, NodeOU `config.yaml`; new `ca-orderer` |
| `configtx.yaml` paths resolved one level too high | now relative to `network/` |
| No chaincode container; invalid package ID | `docker-compose-chaincode.yml` (profile `chaincode`) + `deployCCaaS.sh` computes the real `<label>:<sha256>` package ID, starts the container with it, installs on both peers, approves x2, commits |
| `teardown.sh` wrong compose path; root-owned files | `down` removes only Fabric services (or `--all`), deletes generated files from inside a container |
| `connection-profile.json` / backend paths | consistent with the generated layout; CA `verify: true` |
| Docker socket mounted into peers, ports open to the world, IPFS joins the public network | no socket (CCaaS), every port bound to `127.0.0.1`, IPFS swarm port unpublished + `001-private-node.sh` (no bootstrap peers, no DHT) |
| Obsolete compose `version:` / shared `networks:` blocks, CA CORS `*` | removed; CA CORS disabled |
| Hard-coded node secrets | derived from `CA_ADMIN_PW` |
| No acceptance test | `./network.sh smoke`: real X.509 `role`/`verified` attributes through the real chaincode (10 checks incl. unverified/ungranted/revoked denials) |

Design: only Docker (+Compose, bash, openssl, tar) is needed on the host; Fabric CLI tools run from the official images on the project
network so TLS names verify. See `network/README.md` for ports, steps, backend wiring and troubleshooting.
`collections_config.json`: `requiredPeerCount` 1 -> 0 (one peer per org here; endorsement would otherwise fail on dissemination).
The root `docker-compose.yml` now includes the chaincode module, sets `name: fabric-ehr` and is documented as a convenience only
(`network.sh up` is the supported path because the Fabric services need generated crypto first).

### Unverified assumptions in the network scripts (check on first run)
- The `hyperledger/fabric-tools:2.5.4` image tag exists (override with `FABRIC_TOOLS_IMAGE`).
- The CA's self-signed TLS certificate lists both `ca-<org>` (set via `hostname:`) and `localhost`; the backend verifies it as `localhost`.
- Peers 2.5 ship the stock ccaas external builder (as Fabric's own test network assumes).
- One chaincode container can serve both peers (same package); split into two services if the shared connection misbehaves.
- Genesis-time `AnchorPeers` in `configtx.yaml` are honoured by `configtxgen` 2.5 (cross-org gossip and gateway endorsement depend on it).

## Earlier phases (unchanged, included for a complete tree)
- **Backend signer:** envelope-encrypted per-user Fabric identities (`IDENTITY_KEK`), real CA register/enroll,
  doctor verification re-issues the certificate with `verified=true`, per-user gateway connections.
- **Hardening:** chaincode access control on history/query, composite grant keys, fail-closed expiry; INSERT-only
  enrollment (409), opt-in mocks, migration runner, secret requirements.

## Behaviour changes to be aware of
- **Existing accounts cannot sign in:** users created before this release have no login key and enrollment IDs
  cannot be re-registered. Reset the dev database (or delete those users) and enroll again.
- **Losing browser storage loses the login key and the file-decryption key.** There is no recovery flow yet.
  Multi-device use is not supported (keys live in one browser's IndexedDB).
- A page reload requires one click on "Sign in" (the token is not persisted, by design).
- Creating an `admin` in the UI needs the operator's `ADMIN_BOOTSTRAP_TOKEN` (unless `ALLOW_MOCKS`).
- Grant keys changed to composite keys in chaincode: reset any existing dev ledger.

## Known limitations / still open
- No key rotation or device-recovery/backup flow; self-registration lets anyone claim an unused ID first
  (doctors still need admin verification).
- Rate limiter and sessions' revocation checks are per-deployment simple: the limiter is in-process (use a shared
  limiter behind multiple replicas); every request does one session lookup.
- An XSS bug could still *use* the non-extractable key while the page is open (it cannot steal it). Add a strict
  Content-Security-Policy on the frontend host.
- Backend compromise still means an attacker can transact as any user (not decrypt files); use a KMS-backed KEK.
- Unverified against a live CA/peer: registrar `affiliation: ''`, identity delete, `reenroll`, contract name.
- Event listener is a stub (audit rows are controller-generated); PDC vs public grants; true revocation
  (re-encrypt); Dockerfiles for backend/frontend, CI, Kubernetes/IaC, dependency upgrades (Next 14.1.0) remain open.
