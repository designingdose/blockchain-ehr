#!/usr/bin/env bash
# Deploys the EHR chaincode as an external service (Chaincode-as-a-Service):
#   1. package a tiny ccaas package that only says where the chaincode server is (ehr-cc:9999)
#   2. compute its package ID (<label>:<sha256>) and install the package on both peers
#   3. start the chaincode container with CHAINCODE_ID = that package ID
#   4. both organisations approve the definition (with the private data collection), then commit
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

check_prereqs
BUILD_DIR="$NETWORK_DIR/build"
PKG="/work/build/${CC_NAME}.tar.gz"
ORDERER_CA="${ORDERER_TLS_DIR}/ca.crt"
mkdir -p "$BUILD_DIR"

log "Packaging ${CC_NAME} v${CC_VERSION} (ccaas)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/connection.json" <<JSON
{
  "address": "ehr-cc:${CC_PORT}",
  "dial_timeout": "10s",
  "tls_required": false
}
JSON
cat > "$tmp/metadata.json" <<JSON
{
  "type": "ccaas",
  "label": "${CC_NAME}_${CC_VERSION}"
}
JSON
tar -C "$tmp" -czf "$tmp/code.tar.gz" connection.json
tar -C "$tmp" -czf "$BUILD_DIR/${CC_NAME}.tar.gz" metadata.json code.tar.gz

PACKAGE_ID="$(tools peer lifecycle chaincode calculatepackageid "$PKG" | tr -d '\r\n')"
[[ "$PACKAGE_ID" == "${CC_NAME}_${CC_VERSION}:"* ]] || die "unexpected package ID '${PACKAGE_ID}'"
info "package ID: ${PACKAGE_ID}"

for org in hospital patient; do
  log "Installing on ${org}"
  if ! out="$(peer_as "$org" lifecycle chaincode install "$PKG" 2>&1)"; then
    if grep -qi "already successfully installed" <<<"$out"; then
      info "(already installed)"
    else
      printf '%s\n' "$out" >&2
      die "chaincode install failed on ${org}"
    fi
  fi
done

log "Building and starting the chaincode container"
CHAINCODE_ID="$PACKAGE_ID" compose --profile chaincode up -d --build ehr-cc

COMMON=(-o "${ORDERER_HOST}:7050" --ordererTLSHostnameOverride "$ORDERER_HOST" --tls --cafile "$ORDERER_CA"
        --channelID "$CHANNEL_NAME" --name "$CC_NAME")
DEFINITION=(--version "$CC_VERSION" --sequence "$CC_SEQUENCE" --collections-config /work/collections_config.json)

if peer_as hospital lifecycle chaincode querycommitted -C "$CHANNEL_NAME" -n "$CC_NAME" 2>/dev/null \
     | grep -q "Sequence: ${CC_SEQUENCE},"; then
  log "Definition ${CC_NAME} sequence ${CC_SEQUENCE} is already committed"
else
  for org in hospital patient; do
    log "Approving for ${org}"
    peer_as "$org" lifecycle chaincode approveformyorg "${COMMON[@]}" "${DEFINITION[@]}" --package-id "$PACKAGE_ID"
  done

  log "Checking commit readiness"
  peer_as hospital lifecycle chaincode checkcommitreadiness --channelID "$CHANNEL_NAME" --name "$CC_NAME" \
    "${DEFINITION[@]}" --output json

  log "Committing the definition (endorsed by both organisations)"
  peer_as hospital lifecycle chaincode commit "${COMMON[@]}" "${DEFINITION[@]}" \
    --peerAddresses peer0.hospital.example.com:7051 --tlsRootCertFiles "$(peer_tls_ca hospital)" \
    --peerAddresses peer0.patient.example.com:9051 --tlsRootCertFiles "$(peer_tls_ca patient)"
fi

log "Chaincode ${CC_NAME} deployed"
