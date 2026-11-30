#!/usr/bin/env bash
# Prerequisite check and directory preparation. Safe to run repeatedly.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

log "Checking prerequisites"
check_prereqs
info "docker:   $(docker --version)"
info "compose:  $(docker compose version --short 2>/dev/null || docker compose version)"
info "images:   ${FABRIC_TOOLS_IMAGE}, ${FABRIC_CA_IMAGE}"

log "Preparing directories"
mkdir -p "$NETWORK_DIR/channel-artifacts" "$NETWORK_DIR/build" \
         "$NETWORK_DIR/organizations/fabric-ca/hospital" \
         "$NETWORK_DIR/organizations/fabric-ca/patient" \
         "$NETWORK_DIR/organizations/fabric-ca/orderer"

if [[ "$CA_ADMIN_PW" == "adminpw" ]]; then
  warn "CA_ADMIN_PW is the default 'adminpw'. Fine for local development; set CA_ADMIN_PW in network/.env for anything else."
fi
log "Bootstrap ready"
