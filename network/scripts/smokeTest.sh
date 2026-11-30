#!/usr/bin/env bash
# End-to-end acceptance test against the REAL network: identities with `role`/`verified` certificate attributes
# transact through the actual chaincode, and attribute-based access control is checked by the peers.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

check_prereqs
ORDERER_CA="${ORDERER_TLS_DIR}/ca.crt"
RUN_ID="$(date +%s)"
REC="smoke_rec_${RUN_ID}"
PASS=0; FAIL=0

pass() { PASS=$((PASS + 1)); printf '  \033[32mPASS\033[0m %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '  \033[31mFAIL\033[0m %s\n' "$*"; }
show_tail() { printf '%s\n' "$1" | tail -n 5 | sed 's/^/      /'; }

# enroll_test_identity <org> <name> <role> <verified>
enroll_test_identity() {
  local org="$1" name="$2" role="$3" verified="$4"
  org_env "$org"
  local home="/work/organizations/peerOrganizations/${ORG_DOMAIN}"   # holds the CA admin's MSP from registerEnroll.sh
  local ca_tls="/work/organizations/fabric-ca/${CA_DIR}/tls-cert.pem"
  local pw; pw="$(derive_secret "$CA_ADMIN_PW" "$name")"
  register_identity "$home" --caname "$CA_NAME" --id.name "$name" --id.secret "$pw" --id.type client \
    --id.attrs "role=${role}:ecert,verified=${verified}:ecert" --tls.certfiles "$ca_tls"
  ca_client "$home" enroll -u "https://${name}:${pw}@${CA_HOST}:${CA_PORT}" --caname "$CA_NAME" \
    -M "/work/organizations/smoke/${name}/msp" --tls.certfiles "$ca_tls" >/dev/null
  cp "${NETWORK_DIR}/organizations/peerOrganizations/${ORG_DOMAIN}/msp/config.yaml" \
     "${NETWORK_DIR}/organizations/smoke/${name}/msp/config.yaml"
}

json_args() {  # "a" "b" -> "a","b"
  local out="" a
  for a in "$@"; do out+="${out:+,}\"${a}\""; done
  printf '%s' "$out"
}

# cc_invoke <org> <identity> <function> <arg>...   (endorsed by both orgs, waits for commit)
cc_invoke() {
  local org="$1" name="$2" fn="$3"; shift 3
  PEER_MSP_PATH="/work/organizations/smoke/${name}/msp" peer_as "$org" chaincode invoke \
    -o "${ORDERER_HOST}:7050" --ordererTLSHostnameOverride "$ORDERER_HOST" --tls --cafile "$ORDERER_CA" \
    -C "$CHANNEL_NAME" -n "$CC_NAME" --waitForEvent \
    --peerAddresses peer0.hospital.example.com:7051 --tlsRootCertFiles "$(peer_tls_ca hospital)" \
    --peerAddresses peer0.patient.example.com:9051 --tlsRootCertFiles "$(peer_tls_ca patient)" \
    -c "{\"function\":\"EHRContract:${fn}\",\"Args\":[$(json_args "$@")]}" 2>&1
}

cc_query() {  # <org> <identity> <function> <arg>...
  local org="$1" name="$2" fn="$3"; shift 3
  PEER_MSP_PATH="/work/organizations/smoke/${name}/msp" peer_as "$org" chaincode query \
    -C "$CHANNEL_NAME" -n "$CC_NAME" -c "{\"function\":\"EHRContract:${fn}\",\"Args\":[$(json_args "$@")]}" 2>&1
}

# expect_ok <label> <exit code> <output>
expect_ok() {
  if [[ "$2" -eq 0 ]]; then pass "$1"; else fail "$1"; show_tail "$3"; fi
}

# expect_denied <label> <exit code> <output>
expect_denied() {
  if [[ "$2" -ne 0 ]] && grep -q "Access Denied" <<<"$3"; then
    pass "$1"
  else
    fail "$1 (expected an 'Access Denied' rejection)"; show_tail "$3"
  fi
}

# expect_contains <label> <exit code> <output> <needle>
expect_contains() {
  if [[ "$2" -eq 0 ]] && grep -q "$4" <<<"$3"; then pass "$1"; else fail "$1"; show_tail "$3"; fi
}

log "Enrolling test identities (role / verified are X.509 attributes)"
enroll_test_identity patient  smoke_patient            patient true
enroll_test_identity patient  smoke_stranger           patient true
enroll_test_identity hospital smoke_doctor_ok          doctor  true
enroll_test_identity hospital smoke_doctor_unverified  doctor  false

log "Running chaincode scenarios on channel '${CHANNEL_NAME}'"

rc=0; out="$(cc_invoke patient smoke_patient RegisterRecord "$REC" smoke_patient QmSmokeCid sha256smoke LAB_REPORT)" || rc=$?
expect_ok "patient registers a record" $rc "$out"

rc=0; out="$(cc_query patient smoke_patient GetRecordHistory "$REC")" || rc=$?
expect_contains "owner reads the record's ledger history" $rc "$out" "$REC"

rc=0; out="$(cc_query patient smoke_stranger GetRecordHistory "$REC")" || rc=$?
expect_denied "another patient cannot read that history" $rc "$out"

rc=0; out="$(cc_invoke hospital smoke_doctor_ok VerifyAndLogRead "$REC")" || rc=$?
expect_denied "verified doctor WITHOUT a grant is denied" $rc "$out"

rc=0; out="$(cc_invoke patient smoke_patient GrantAccess "$REC" smoke_doctor_unverified 0)" || rc=$?
expect_ok "patient grants access to the unverified doctor" $rc "$out"
rc=0; out="$(cc_invoke hospital smoke_doctor_unverified VerifyAndLogRead "$REC")" || rc=$?
expect_denied "UNVERIFIED doctor with a grant is still denied" $rc "$out"

rc=0; out="$(cc_invoke patient smoke_patient GrantAccess "$REC" smoke_doctor_ok 0)" || rc=$?
expect_ok "patient grants access to the verified doctor" $rc "$out"
rc=0; out="$(cc_invoke hospital smoke_doctor_ok VerifyAndLogRead "$REC")" || rc=$?
expect_contains "verified doctor with a grant reads the record" $rc "$out" "QmSmokeCid"

rc=0; out="$(cc_invoke patient smoke_patient RevokeAccess "$REC" smoke_doctor_ok)" || rc=$?
expect_ok "patient revokes the grant" $rc "$out"
rc=0; out="$(cc_invoke hospital smoke_doctor_ok VerifyAndLogRead "$REC")" || rc=$?
expect_denied "doctor is denied again after revocation" $rc "$out"

log "Result: ${PASS} passed, ${FAIL} failed"
[[ $FAIL -eq 0 ]] || exit 1
