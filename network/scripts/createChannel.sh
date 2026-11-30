#!/usr/bin/env bash
# Creates the genesis block for the channel, joins the orderer (channel participation API, no system channel)
# and joins both peers. Anchor peers come from configtx.yaml, so the two organisations can gossip and
# discover each other (needed for cross-org endorsement through the Fabric Gateway).
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

check_prereqs
mkdir -p "$NETWORK_DIR/channel-artifacts"
BLOCK="/work/channel-artifacts/${CHANNEL_NAME}.block"

log "Generating genesis block for '${CHANNEL_NAME}'"
tools configtxgen -profile TwoOrgsApplicationGenesis -outputBlock "$BLOCK" -channelID "$CHANNEL_NAME"

osn() { tools osnadmin channel "$@" -o "${ORDERER_HOST}:7053" \
          --ca-file "${ORDERER_TLS_DIR}/ca.crt" \
          --client-cert "${ORDERER_TLS_DIR}/server.crt" \
          --client-key "${ORDERER_TLS_DIR}/server.key"; }

log "Joining the orderer to '${CHANNEL_NAME}'"
wait_for_port localhost 7053
if osn list 2>/dev/null | grep -q "participation/v1/channels/${CHANNEL_NAME}"; then
  info "(orderer already on the channel)"
else
  osn join --channelID "$CHANNEL_NAME" --config-block "$BLOCK"
fi

for org in hospital patient; do
  org_env "$org"
  log "Joining ${PEER_HOST} to '${CHANNEL_NAME}'"
  wait_for_port localhost "$PEER_PORT"
  if peer_as "$org" channel list 2>/dev/null | grep -qx "$CHANNEL_NAME"; then
    info "(already joined)"
  else
    peer_as "$org" channel join -b "$BLOCK"
  fi
done

log "Channel '${CHANNEL_NAME}' is ready"
