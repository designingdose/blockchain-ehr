#!/usr/bin/env bash
# Shared helpers for the network scripts. Source it; do not execute it.
#
# Design: the host needs only `docker` (with the Compose plugin), `bash`, `openssl` and `tar`. Every Fabric
# binary (fabric-ca-client, configtxgen, osnadmin, peer) runs inside the official images, attached to the
# project's Docker network. That means no Fabric binaries to install, the same behaviour on Linux, macOS and
# Windows (Git Bash / WSL), and containers reach peers/orderer/CAs by their real DNS names, so the TLS
# certificates (issued for those names) verify without hostname overrides.

set -euo pipefail

NETWORK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Optional overrides (simple KEY=VALUE lines; see .env.example)
if [[ -f "$NETWORK_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$NETWORK_DIR/.env"
  set +a
fi

: "${COMPOSE_PROJECT_NAME:=fabric-ehr}"
: "${FABRIC_VERSION:=2.5.4}"
: "${FABRIC_CA_VERSION:=1.5.7}"
: "${FABRIC_TOOLS_IMAGE:=hyperledger/fabric-tools:${FABRIC_VERSION}}"
: "${FABRIC_CA_IMAGE:=hyperledger/fabric-ca:${FABRIC_CA_VERSION}}"
: "${CHANNEL_NAME:=ehr-channel}"
: "${CC_NAME:=ehr-cc}"
: "${CC_VERSION:=1.0}"
: "${CC_SEQUENCE:=1}"
: "${CC_PORT:=9999}"
: "${CA_ADMIN_USER:=admin}"
: "${CA_ADMIN_PW:=adminpw}"
export COMPOSE_PROJECT_NAME FABRIC_VERSION FABRIC_CA_VERSION CC_VERSION CC_PORT CA_ADMIN_USER CA_ADMIN_PW

DOCKER_NET="${COMPOSE_PROJECT_NAME}_default"
ORDERER_HOST="orderer.example.com"
ORDERER_DIR="ordererOrganizations/example.com"
ORDERER_TLS_DIR="/work/organizations/${ORDERER_DIR}/orderers/${ORDERER_HOST}/tls"

# Git Bash (MSYS) rewrites arguments that look like paths; we pass container paths, so switch that off.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

COMPOSE_FILES=(
  -f "$NETWORK_DIR/docker/docker-compose-ca.yml"
  -f "$NETWORK_DIR/docker/docker-compose-net.yml"
  -f "$NETWORK_DIR/docker/docker-compose-services.yml"
  -f "$NETWORK_DIR/docker/docker-compose-chaincode.yml"
)

# On Linux/macOS run containers as the invoking user so generated files are not root-owned.
case "$(uname -s)" in
  Linux*|Darwin*) USER_ARGS=(--user "$(id -u):$(id -g)") ;;
  *) USER_ARGS=() ;;
esac

log()  { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '\033[33mWARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

compose() {
  local env_file=()
  [[ -f "$NETWORK_DIR/.env" ]] && env_file=(--env-file "$NETWORK_DIR/.env")
  docker compose -p "$COMPOSE_PROJECT_NAME" ${env_file[@]+"${env_file[@]}"} "${COMPOSE_FILES[@]}" "$@"
}

# Run an image on the project network with this directory mounted at /work.
_run() {
  docker run --rm --network "$DOCKER_NET" ${USER_ARGS[@]+"${USER_ARGS[@]}"} \
    -v "$(host_path "$NETWORK_DIR"):/work" -w /work "$@"
}

# ca_client <client-home (container path)> <fabric-ca-client args...>
ca_client() {
  local home="$1"; shift
  _run -e FABRIC_CA_CLIENT_HOME="$home" "$FABRIC_CA_IMAGE" fabric-ca-client "$@"
}

# tools <command...>   e.g. tools configtxgen ...   (FABRIC_CFG_PATH=/work so configtxgen finds configtx.yaml)
tools() {
  _run -e FABRIC_CFG_PATH=/work "$FABRIC_TOOLS_IMAGE" "$@"
}

# Sets ORG_* for one of: hospital | patient
org_env() {
  case "$1" in
    hospital)
      ORG_NAME=HospitalOrg; ORG_MSP=HospitalOrgMSP; ORG_DOMAIN=hospital.example.com
      PEER_HOST=peer0.hospital.example.com; PEER_PORT=7051
      CA_HOST=ca-hospital; CA_PORT=7054; CA_NAME=ca-hospital; CA_DIR=hospital ;;
    patient)
      ORG_NAME=PatientOrg; ORG_MSP=PatientOrgMSP; ORG_DOMAIN=patient.example.com
      PEER_HOST=peer0.patient.example.com; PEER_PORT=9051
      CA_HOST=ca-patient; CA_PORT=8054; CA_NAME=ca-patient; CA_DIR=patient ;;
    *) die "unknown org '$1'" ;;
  esac
}

peer_tls_ca() {  # container path of an org's peer TLS root cert
  org_env "$1"
  printf '/work/organizations/peerOrganizations/%s/peers/%s/tls/ca.crt' "$ORG_DOMAIN" "$PEER_HOST"
}

# peer_as <org> <peer args...>
# Runs the `peer` CLI as the org's Admin. Set PEER_MSP_PATH (container path) to act as another identity.
peer_as() {
  local org="$1"; shift
  org_env "$org"
  local msp="${PEER_MSP_PATH:-/work/organizations/peerOrganizations/${ORG_DOMAIN}/users/Admin@${ORG_DOMAIN}/msp}"
  local tls_ca; tls_ca="$(peer_tls_ca "$org")"
  _run \
    -e CORE_PEER_TLS_ENABLED=true \
    -e CORE_PEER_LOCALMSPID="$ORG_MSP" \
    -e CORE_PEER_TLS_ROOTCERT_FILE="$tls_ca" \
    -e CORE_PEER_MSPCONFIGPATH="$msp" \
    -e CORE_PEER_ADDRESS="${PEER_HOST}:${PEER_PORT}" \
    "$FABRIC_TOOLS_IMAGE" peer "$@"
}

# Deterministic per-identity secret derived from the CA admin password (nothing is hard-coded, and re-running
# the scripts registers the same secrets, so "already registered" is harmless).
derive_secret() {
  printf '%s' "$1:$2" | openssl dgst -sha256 | awk '{print $NF}' | cut -c1-32
}

# register_identity <client-home> <fabric-ca-client register args...>; tolerates "already registered".
register_identity() {
  local home="$1"; shift
  local out
  if ! out=$(ca_client "$home" register "$@" 2>&1); then
    if grep -qi "already registered" <<<"$out"; then
      info "(already registered)"
      return 0
    fi
    printf '%s\n' "$out" >&2
    die "identity registration failed"
  fi
}

# NodeOUs let the MSP tell clients / peers / admins / orderers apart by the OU in their certificates.
write_nodeou_config() {  # <msp dir> <ca cert file name inside cacerts/>
  cat > "$1/config.yaml" <<YAML
NodeOUs:
  Enable: true
  ClientOUIdentifier:
    Certificate: cacerts/$2
    OrganizationalUnitIdentifier: client
  PeerOUIdentifier:
    Certificate: cacerts/$2
    OrganizationalUnitIdentifier: peer
  AdminOUIdentifier:
    Certificate: cacerts/$2
    OrganizationalUnitIdentifier: admin
  OrdererOUIdentifier:
    Certificate: cacerts/$2
    OrganizationalUnitIdentifier: orderer
YAML
}

wait_for_port() {  # <host> <port> [timeout-seconds]
  local host="$1" port="$2" timeout="${3:-90}" waited=0
  [[ -n "${SKIP_WAITS:-}" ]] && return 0
  info "waiting for ${host}:${port} ..."
  until (exec 3<>"/dev/tcp/${host}/${port}") 2>/dev/null; do
    waited=$((waited + 1))
    [[ $waited -ge $timeout ]] && die "timed out waiting for ${host}:${port}"
    sleep 1
  done
}

check_prereqs() {
  command -v docker  >/dev/null 2>&1 || die "docker is not installed or not on PATH"
  docker compose version >/dev/null 2>&1 || die "the Docker Compose plugin (docker compose) is required"
  docker info >/dev/null 2>&1 || die "the Docker daemon is not running"
  command -v openssl >/dev/null 2>&1 || die "openssl is required"
  command -v tar     >/dev/null 2>&1 || die "tar is required"
}
