#!/usr/bin/env bash
# Removes the Fabric network, its volumes and ALL generated crypto/artifacts. With --all it also removes the
# application infrastructure (PostgreSQL + IPFS) and their data volumes.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

ALL=false
[[ "${1:-}" == "--all" ]] && ALL=true

check_prereqs
log "Stopping and removing Fabric containers"
FABRIC_SERVICES=(ehr-cc peer0.hospital.example.com peer0.patient.example.com couchdb-hospital couchdb-patient
                 orderer.example.com ca-hospital ca-patient ca-orderer)
compose --profile chaincode rm -sfv "${FABRIC_SERVICES[@]}" 2>/dev/null || true
for v in orderer.example.com peer0.hospital.example.com peer0.patient.example.com; do
  docker volume rm "${COMPOSE_PROJECT_NAME}_${v}" >/dev/null 2>&1 || true
done

if $ALL; then
  log "Removing application infrastructure and its data"
  compose rm -sfv postgres ipfs 2>/dev/null || true
  for v in postgres_data ipfs_staging ipfs_data; do
    docker volume rm "${COMPOSE_PROJECT_NAME}_${v}" >/dev/null 2>&1 || true
  done
fi

# Generated files may be owned by root (the CA containers wrote them), so delete them from inside a container.
log "Deleting generated crypto material and artifacts"
docker run --rm -v "$(host_path "$NETWORK_DIR"):/work" alpine sh -c '
  rm -rf /work/organizations/peerOrganizations /work/organizations/ordererOrganizations /work/organizations/smoke \
         /work/channel-artifacts /work/build
  for d in hospital patient orderer; do
    if [ -d /work/organizations/fabric-ca/$d ]; then
      find /work/organizations/fabric-ca/$d -mindepth 1 ! -name fabric-ca-server-config.yaml -delete
    fi
  done
  true'

log "Teardown complete"
