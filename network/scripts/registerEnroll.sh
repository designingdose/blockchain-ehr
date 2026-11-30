#!/usr/bin/env bash
# Issues every identity the network needs from the three Fabric CAs (ca-hospital, ca-patient, ca-orderer):
#   per organisation: CA admin, node (peer0 / orderer) MSP + TLS certificates, and an organisation Admin.
# Afterwards the on-disk layout is what configtx.yaml and docker-compose-net.yml expect:
#   organizations/peerOrganizations/<org>/{msp, peers/<peer>/{msp,tls}, users/Admin@<org>/msp}
#   organizations/ordererOrganizations/example.com/{msp, orderers/orderer.example.com/{msp,tls}, users/Admin@example.com/msp}
# Requires the CAs to be running (network.sh up does that).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# Fills the NODE_*/ADMIN_*/ORG_DIR globals used by enroll_org for "hospital", "patient" or "orderer".
configure_org() {
  case "$1" in
    hospital|patient)
      org_env "$1"
      ORG_DIR="peerOrganizations/${ORG_DOMAIN}"
      NODE_SUBDIR=peers; NODE_TYPE=peer; NODE_NAME=peer0; NODE_HOST="$PEER_HOST"
      ADMIN_NAME="${1}admin"; ADMIN_USER_DIR="Admin@${ORG_DOMAIN}" ;;
    orderer)
      ORG_NAME=OrdererOrg
      ORG_DIR="$ORDERER_DIR"
      CA_HOST=ca-orderer; CA_PORT=9054; CA_NAME=ca-orderer; CA_DIR=orderer
      NODE_SUBDIR=orderers; NODE_TYPE=orderer; NODE_NAME=orderer; NODE_HOST="$ORDERER_HOST"
      ADMIN_NAME=ordereradmin; ADMIN_USER_DIR="Admin@example.com" ;;
    *) die "unknown org '$1'" ;;
  esac
  NODE_PW="$(derive_secret "$CA_ADMIN_PW" "$NODE_NAME@$1")"
  ADMIN_PW="$(derive_secret "$CA_ADMIN_PW" "$ADMIN_NAME@$1")"
}

enroll_org() {
  local home="/work/organizations/${ORG_DIR}"
  local host_home="${NETWORK_DIR}/organizations/${ORG_DIR}"
  local ca_tls="/work/organizations/fabric-ca/${CA_DIR}/tls-cert.pem"
  local ca_url="${CA_HOST}:${CA_PORT}"
  local node_msp="${host_home}/${NODE_SUBDIR}/${NODE_HOST}/msp"
  local node_tls="${host_home}/${NODE_SUBDIR}/${NODE_HOST}/tls"

  [[ -f "${NETWORK_DIR}/organizations/fabric-ca/${CA_DIR}/ca-cert.pem" ]] \
    || die "ca-cert.pem for ${CA_NAME} not found: is the CA running? (network.sh up starts it)"

  log "${ORG_NAME}: enrolling CA admin"
  mkdir -p "$host_home"
  ca_client "$home" enroll -u "https://${CA_ADMIN_USER}:${CA_ADMIN_PW}@${ca_url}" \
    --caname "$CA_NAME" --tls.certfiles "$ca_tls"

  local ca_cert_file
  ca_cert_file="$(basename "$(ls "$host_home"/msp/cacerts/*.pem | head -n 1)")"
  write_nodeou_config "${host_home}/msp" "$ca_cert_file"

  # The CA root doubles as the TLS root: TLS certificates below are issued by the same CA (tls profile).
  mkdir -p "${host_home}/msp/tlscacerts"
  cp "${NETWORK_DIR}/organizations/fabric-ca/${CA_DIR}/ca-cert.pem" "${host_home}/msp/tlscacerts/ca.crt"

  log "${ORG_NAME}: registering ${NODE_NAME} and ${ADMIN_NAME}"
  register_identity "$home" --caname "$CA_NAME" --id.name "$NODE_NAME" --id.secret "$NODE_PW" \
    --id.type "$NODE_TYPE" --tls.certfiles "$ca_tls"
  register_identity "$home" --caname "$CA_NAME" --id.name "$ADMIN_NAME" --id.secret "$ADMIN_PW" \
    --id.type admin --tls.certfiles "$ca_tls"

  log "${ORG_NAME}: enrolling ${NODE_HOST} (MSP)"
  ca_client "$home" enroll -u "https://${NODE_NAME}:${NODE_PW}@${ca_url}" --caname "$CA_NAME" \
    -M "${home}/${NODE_SUBDIR}/${NODE_HOST}/msp" \
    --csr.hosts "$NODE_HOST" --csr.hosts localhost --tls.certfiles "$ca_tls"
  cp "${host_home}/msp/config.yaml" "${node_msp}/config.yaml"
  mkdir -p "${node_msp}/tlscacerts"
  cp "${NETWORK_DIR}/organizations/fabric-ca/${CA_DIR}/ca-cert.pem" "${node_msp}/tlscacerts/ca.crt"

  log "${ORG_NAME}: enrolling ${NODE_HOST} (TLS)"
  ca_client "$home" enroll -u "https://${NODE_NAME}:${NODE_PW}@${ca_url}" --caname "$CA_NAME" \
    -M "${home}/${NODE_SUBDIR}/${NODE_HOST}/tls" --enrollment.profile tls \
    --csr.hosts "$NODE_HOST" --csr.hosts localhost --tls.certfiles "$ca_tls"
  cp "$node_tls"/tlscacerts/* "${node_tls}/ca.crt"
  cp "$node_tls"/signcerts/*  "${node_tls}/server.crt"
  cp "$node_tls"/keystore/*   "${node_tls}/server.key"

  log "${ORG_NAME}: enrolling ${ADMIN_NAME}"
  ca_client "$home" enroll -u "https://${ADMIN_NAME}:${ADMIN_PW}@${ca_url}" --caname "$CA_NAME" \
    -M "${home}/users/${ADMIN_USER_DIR}/msp" --tls.certfiles "$ca_tls"
  cp "${host_home}/msp/config.yaml" "${host_home}/users/${ADMIN_USER_DIR}/msp/config.yaml"
}

check_prereqs
for org in orderer hospital patient; do
  configure_org "$org"
  enroll_org
done

log "Identity enrollment complete"
info "Organization MSPs and node certificates are under network/organizations/ (git-ignored; never commit them)."
