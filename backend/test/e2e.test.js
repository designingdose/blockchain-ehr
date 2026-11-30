const crypto = require('crypto');

async function runE2ETests() {
  console.log('====================================================');
  console.log('   FABRIC EHR END-TO-END SYSTEM VERIFICATION TEST   ');
  console.log('====================================================\n');

  const BACKEND_URL = 'http://localhost:4000/api';
  const FRONTEND_URL = 'http://localhost:3000';

  // 1. Health Checks
  console.log('[1/7] Testing Gateway Backend Health...');
  const healthRes = await fetch('http://localhost:4000/health');
  if (!healthRes.ok) throw new Error(`Backend health check failed: ${healthRes.statusText}`);
  const healthData = await healthRes.json();
  console.log(`  -> Backend Status: ${healthData.status} (Timestamp: ${healthData.timestamp})`);

  console.log('[2/7] Testing Next.js Frontend Availability...');
  const frontendRes = await fetch(FRONTEND_URL);
  if (!frontendRes.ok) throw new Error(`Frontend check failed: ${frontendRes.statusText}`);
  console.log(`  -> Frontend Status: ${frontendRes.status} OK`);

  // Generate simulated client RSA-2048 Keypairs
  console.log('\n[3/7] Generating Client RSA-2048 Keypairs (Simulating Web Crypto)...');
  const patientKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const doctorKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

  const patientPublicPEM = patientKeys.publicKey.export({ type: 'spki', format: 'pem' });
  const doctorPublicPEM = doctorKeys.publicKey.export({ type: 'spki', format: 'pem' });
  console.log('  -> RSA-2048 keys generated successfully.');

  // Enroll Patient
  console.log('\n[4/7] Enrolling Identities with Fabric CAs...');
  const patientEnrollRes = await fetch(`${BACKEND_URL}/auth/enroll`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      enrollmentId: 'patient_e2e_alice',
      role: 'patient',
      publicKeyPEM: patientPublicPEM,
      fullName: 'Alice Test Patient'
    })
  });
  const patientEnrollData = await patientEnrollRes.json();
  console.log(`  -> Enrolled Patient: ${patientEnrollData.data.enrollmentId} (MSP: ${patientEnrollData.data.mspId}, role: ${patientEnrollData.data.role})`);

  // Enroll Doctor
  const doctorEnrollRes = await fetch(`${BACKEND_URL}/auth/enroll`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      enrollmentId: 'doctor_e2e_bob',
      role: 'doctor',
      publicKeyPEM: doctorPublicPEM,
      fullName: 'Dr. Bob Test Physician'
    })
  });
  const doctorEnrollData = await doctorEnrollRes.json();
  console.log(`  -> Enrolled Doctor: ${doctorEnrollData.data.enrollmentId} (verified: ${doctorEnrollData.data.isVerified})`);

  // Hospital Admin Verifies Doctor
  const verifyDoctorRes = await fetch(`${BACKEND_URL}/auth/verify-doctor`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ doctorEnrollmentId: 'doctor_e2e_bob' })
  });
  const verifyDoctorData = await verifyDoctorRes.json();
  console.log(`  -> Admin Verified Doctor: ${verifyDoctorData.data.enrollment_id} (is_verified: ${verifyDoctorData.data.is_verified})`);

  // 5. Upload Encrypted Medical Record
  console.log('\n[5/7] Uploading Encrypted Medical Record...');
  const plainMedicalText = 'PATIENT DIAGNOSIS: Normal cardiac rhythm, blood pressure 120/80 mmHg. No anomalies detected.';
  const fileHash = crypto.createHash('sha256').update(plainMedicalText).digest('hex');

  // Symmetric AES-256-GCM encryption
  const aesKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
  const encryptedFile = Buffer.concat([cipher.update(Buffer.from(plainMedicalText)), cipher.final()]);
  const authTag = cipher.getAuthTag();

  // Wrap AES key with Patient's RSA Public Key
  const wrappedKeyForPatient = crypto.publicEncrypt(
    { key: patientPublicPEM, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    aesKey
  ).toString('base64');

  const uploadRes = await fetch(`${BACKEND_URL}/records/upload`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      patientEnrollmentId: 'patient_e2e_alice',
      callerEnrollmentId: 'patient_e2e_alice',
      callerMSP: 'PatientOrgMSP',
      recordType: 'DIAGNOSIS',
      title: 'Annual Cardiology Report 2026',
      fileHash,
      encryptedFileBase64: encryptedFile.toString('base64'),
      encryptedSymmetricKey: wrappedKeyForPatient,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      mimeType: 'text/plain'
    })
  });
  const uploadData = await uploadRes.json();
  if (!uploadRes.ok) {
    console.error('Upload failed with status', uploadRes.status, uploadData);
    throw new Error(`Upload failed: ${JSON.stringify(uploadData)}`);
  }
  const recordId = uploadData.data.recordId;
  console.log(`  -> Record Uploaded: ID=${recordId}`);
  console.log(`  -> IPFS CID: ${uploadData.data.ipfsCid}`);
  console.log(`  -> Ledger SHA-256 Hash: ${uploadData.data.fileHash}`);

  // 6. Access Grant & Doctor Decryption
  console.log('\n[6/7] Granting Doctor Access & Verifying Ledger Trace...');
  // Patient unwraps AES key and re-wraps with Doctor's public key
  const wrappedKeyForDoctor = crypto.publicEncrypt(
    { key: doctorPublicPEM, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    aesKey
  ).toString('base64');

  const grantRes = await fetch(`${BACKEND_URL}/records/${recordId}/grant`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      doctorEnrollmentId: 'doctor_e2e_bob',
      encryptedSymmetricKey: wrappedKeyForDoctor,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      expiresAt: '0',
      callerEnrollmentId: 'patient_e2e_alice'
    })
  });
  const grantData = await grantRes.json();
  console.log(`  -> Access Granted to: ${grantData.data.accessKey.grantee_enrollment_id}`);

  // Doctor Reads & Decrypts
  const readRes = await fetch(`${BACKEND_URL}/records/${recordId}?callerEnrollmentId=doctor_e2e_bob&callerRole=doctor`);
  const readData = await readRes.json();

  // Doctor unwraps AES key using Doctor's Private Key
  const unwrappedDoctorAESKey = crypto.privateDecrypt(
    { key: doctorKeys.privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    Buffer.from(readData.data.encryptedSymmetricKey, 'base64')
  );

  // Decrypt ciphertext
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    unwrappedDoctorAESKey,
    Buffer.from(readData.data.iv, 'base64')
  );
  decipher.setAuthTag(Buffer.from(readData.data.authTag, 'base64'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(readData.data.encryptedFileBase64, 'base64')),
    decipher.final()
  ]).toString('utf8');

  // Verify hash matches ledger
  const recomputedHash = crypto.createHash('sha256').update(decrypted).digest('hex');
  if (recomputedHash !== readData.data.ledgerVerification.fileHash) {
    throw new Error('Integrity validation failed! Recomputed hash does not match ledger.');
  }
  console.log(`  -> Doctor Successfully Decrypted Content: "${decrypted.substring(0, 48)}..."`);
  console.log(`  -> SHA-256 Ledger Integrity Assertion: MATCH (${recomputedHash})`);

  // 7. Audit Trail Verification
  console.log('\n[7/7] Checking Tamper-Proof Audit Trail...');
  const auditRes = await fetch(`${BACKEND_URL}/records/${recordId}/audit`);
  const auditData = await auditRes.json();
  console.log(`  -> Ledger History Entries: ${auditData.data.ledgerHistory.length}`);
  console.log(`  -> Synced Event Log Entries: ${auditData.data.auditLogs.length}`);
  auditData.data.auditLogs.forEach((log) => {
    console.log(`     • [${log.event_type}] by ${log.actor_enrollment_id} (${log.actor_msp_id}) at ${log.timestamp}`);
  });

  console.log('\n====================================================');
  console.log('   ALL END-TO-END TESTS COMPLETED SUCCESSFULLY! ✓   ');
  console.log('====================================================');
}

runE2ETests().catch((err) => {
  console.error('\nE2E Test Failed:', err);
  process.exit(1);
});
