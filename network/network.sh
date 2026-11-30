#!/usr/bin/env bash
# One entry point for the whole stack.
#   ./network.sh up [--no-infra]   CAs -> identities -> orderer/peers -> channel -> chaincode -> Postgres + IPFS
#   ./network.sh smoke             end-to-end chaincode + access-control test on the running network
#   ./network.sh status            containers, channel membership and the committed chaincode
#   ./network.sh logs <service>    follow one service's logs (e.g. peer0.hospital.example.com)
#   ./network.sh down [--all]      remove the Fabric network and generated crypto (--all: also Postgres + IPFS data)
#   ./network.sh restart           down + up
# Requirements: Docker with the Compose plugin, bash, openssl, tar. No Fabric binaries needed.
set -euo pipefail
SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/scripts"
source "$SCRIPTS/lib.sh"

crypto_exists() {
  [[ -f "$NETWORK_DIR/organizations/${ORDERER_DIR}/orderers/${ORDERER_HOST}/tls/server.key" \
  && -f "$NETWORK_DIR/organizations/peerOrganizations/hospital.example.com/peers/peer0.hospital.example.com/tls/server.key" \
  && -f "$NETWORK_DIR/organizations/peerOrganizations/patient.example.com/peers/peer0.patient.example.com/tls/server.key" ]]
}

cmd_up() {
  local infra=true
  [[ "${1:-}" == "--no-infra" ]] && infra=false

  bash "$SCRIPTS/bootstrap.sh"

  log "Starting certificate authorities"
  compose up -d ca-hospital ca-patient ca-orderer
  for p in 7054 8054 9054; do wait_for_port localhost "$p"; done
  [[ -n "${SKIP_WAITS:-}" ]] || sleep 3   # let each CA finish writing its key material

  if crypto_exists; then
    log "Identities already issued; skipping enrollment (run './network.sh down' to start from scratch)"
  else
    bash "$SCRIPTS/registerEnroll.sh"
  fi

  log "Starting orderer, peers and CouchDB"
  compose up -d orderer.example.com couchdb-hospital couchdb-patient peer0.hospital.example.com peer0.patient.example.com
  for p in 7050 7051 9051; do wait_for_port localhost "$p"; done

  bash "$SCRIPTS/createChannel.sh"
  bash "$SCRIPTS/deployCCaaS.sh"

  if $infra; then
    log "Starting PostgreSQL and IPFS"
    compose up -d postgres ipfs
  fi

  log "Network is up"
  info "Next: ./network.sh smoke     (end-to-end test)"
  info "Then point the backend at it (backend/.env): FABRIC_LIVE_ENABLED=true, AUTH_JWT_SECRET, IDENTITY_KEK, DATABASE_URL."
}

cmd_status() {
  check_prereqs
  compose --profile chaincode ps
  for org in hospital patient; do
    org_env "$org"
    log "Channels joined by ${PEER_HOST}"
    peer_as "$org" channel list 2>&1 || true
  done
  log "Committed chaincode definition"
  peer_as hospital lifecycle chaincode querycommitted -C "$CHANNEL_NAME" 2>&1 || true
}

case "${1:-help}" in
  up)       shift; cmd_up "$@" ;;
  smoke)    bash "$SCRIPTS/smokeTest.sh" ;;
  status)   cmd_status ;;
  logs)     shift; check_prereqs; compose --profile chaincode logs -f "${1:?usage: network.sh logs <service>}" ;;
  down)     shift; bash "$SCRIPTS/teardown.sh" "$@" ;;
  restart)  bash "$SCRIPTS/teardown.sh"; cmd_up ;;
  *)        sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' ;;
esac
