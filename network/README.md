# Fabric network for the EHR system

One command brings up a complete, TLS-secured two-organisation Fabric 2.5 network, deploys the chaincode and
starts PostgreSQL and a private IPFS node:

```bash
cd network
./network.sh up        # CAs -> identities -> orderer + peers -> channel -> chaincode -> Postgres + IPFS
./network.sh smoke     # end-to-end access-control test against the real peers
./network.sh status
./network.sh down      # remove the Fabric network + generated crypto  (--all also wipes Postgres/IPFS data)
```

**Requirements:** Docker with the Compose plugin (v2), `bash`, `openssl`, `tar`. On Windows use Git Bash or WSL.
No Fabric binaries are needed: `fabric-ca-client`, `configtxgen`, `osnadmin` and `peer` run from the official
images (`hyperledger/fabric-ca`, `hyperledger/fabric-tools`) on the project network, so containers reach each other
by their real DNS names and the TLS certificates verify. Defaults live in `.env.example`.

## What `up` does

| Step | Script | Result |
|---|---|---|
| 1 | `scripts/bootstrap.sh` | checks Docker, creates directories |
| 2 | `docker compose up` | three Fabric CAs: `ca-hospital` :7054, `ca-patient` :8054, `ca-orderer` :9054 |
| 3 | `scripts/registerEnroll.sh` | per organisation: CA admin, node MSP + TLS certificates, organisation Admin (NodeOUs enabled) |
| 4 | `docker compose up` | orderer (Raft, channel participation API), peer0 + CouchDB per organisation |
| 5 | `scripts/createChannel.sh` | genesis block (`configtx.yaml`), orderer joins, both peers join, anchor peers set |
| 6 | `scripts/deployCCaaS.sh` | ccaas package, package ID, install on both peers, chaincode container, approve x2, commit |
| 7 | `docker compose up` | PostgreSQL 16 and a private IPFS (Kubo) node |

Re-running `up` is safe: existing identities, channel membership and the committed chaincode are detected and skipped.

## Ports (all bound to 127.0.0.1)

| Service | Port | Service | Port |
|---|---|---|---|
| ca-hospital / ca-patient / ca-orderer | 7054 / 8054 / 9054 | orderer (gRPC / admin) | 7050 / 7053 |
| peer0.hospital | 7051 | peer0.patient | 9051 |
| CouchDB hospital / patient | 5984 / 7984 | PostgreSQL | 5432 |
| IPFS API / gateway | 5001 / 8080 | | |

## Connecting the backend

In `backend/.env` set `FABRIC_LIVE_ENABLED=true`, `AUTH_JWT_SECRET`, `IDENTITY_KEK`, `DATABASE_URL`, and keep
`CA_*_ADMIN_SECRET` equal to `CA_ADMIN_PW` here. The backend defaults already point at the files this network
generates (`network/organizations/...`): peer TLS roots, CA TLS certificates and the peer endpoints
`localhost:7051` / `localhost:9051`. The backend then registers users with `role` and `verified` attributes at the
CA and signs as each user (see the backend `.env.example`).

## `smoke` checks (real peers, real X.509 attributes)

Patient registers a record; owner reads its history; another patient is denied; a verified doctor without a grant
is denied; an unverified doctor with a grant is still denied; a verified doctor with a grant reads the record;
revocation takes effect immediately. Any failure exits non-zero.

## Design notes

- **Chaincode as a service.** Peers dial `ehr-cc:9999`; no Docker socket is mounted into peers. One container
  serves both peers (both install the same package). `CHAINCODE_ID` is the package ID computed by the script.
- **Private data collection.** `requiredPeerCount` is 0 in `collections_config.json` because each organisation has
  exactly one peer here; raise it when you add peers. (The chaincode also mirrors grants to world state; see the
  analysis report finding H3.)
- **Secrets.** Node and admin enrollment secrets are derived from `CA_ADMIN_PW`, nothing is hard-coded. The CA
  server state and all generated crypto under `organizations/` are git-ignored, and the org `msp/` folders contain
  the CA admin's private key (as in Fabric's own test network): treat the directory as secret.
- **Not production.** Single orderer, single peer per organisation, default passwords, self-signed CAs.

## Troubleshooting

- `docker: ... fabric-tools ... not found`: the tools image tag differs; set `FABRIC_TOOLS_IMAGE` in `.env`.
- TLS errors from the backend to a CA: the CA's self-signed certificate must list `localhost`; inspect it with
  `openssl x509 -in organizations/fabric-ca/hospital/tls-cert.pem -noout -text | grep -A1 Alternative`.
- Endorsement fails with "no combination of peers": the organisations cannot see each other. Check
  `./network.sh logs peer0.hospital.example.com` for gossip/anchor-peer messages.
- Start over completely: `./network.sh down --all && ./network.sh up`.
