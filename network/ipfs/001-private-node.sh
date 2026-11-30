#!/bin/sh
# Runs once at container start (Kubo `container-init.d`). Keeps this node out of the public IPFS network so
# the CIDs of (encrypted) medical files are not announced to public DHT peers.
set -e
ipfs bootstrap rm --all
ipfs config Routing.Type none
ipfs config --json Swarm.DisableNatPortMap true
ipfs config --json Discovery.MDNS.Enabled false
