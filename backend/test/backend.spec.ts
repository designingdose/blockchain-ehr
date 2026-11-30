import request from 'supertest';
import { app } from '../src/index';
import { registerAndLogin, TestUser } from './helpers/authHelper';

describe('Backend Gateway API Test Suite (authenticated)', () => {
  let patient: TestUser;
  let doctor: TestUser;
  let admin: TestUser;
  let testRecordId: string;

  beforeAll(async () => {
    patient = await registerAndLogin(app, 'patient_alice', 'patient', 'Alice Patient');
    doctor = await registerAndLogin(app, 'doctor_bob', 'doctor', 'Dr. Bob');
    admin = await registerAndLogin(app, 'admin_hospital', 'admin', 'Hospital Admin');
  });

  describe('Enrollment and verification', () => {
    it('should have enrolled a patient with PatientOrgMSP, verified by default', async () => {
      const res = await request(app).get('/api/auth/me').set(patient.auth);
      expect(res.status).toBe(200);
      expect(res.body.data.enrollmentId).toBe('patient_alice');
      expect(res.body.data.mspId).toBe('PatientOrgMSP');
      expect(res.body.data.role).toBe('patient');
      expect(res.body.data.isVerified).toBe(true);
    });

    it('should have enrolled a doctor with HospitalOrgMSP pending admin verification', async () => {
      const res = await request(app).get('/api/auth/me').set(doctor.auth);
      expect(res.body.data.role).toBe('doctor');
      expect(res.body.data.mspId).toBe('HospitalOrgMSP');
      expect(res.body.data.isVerified).toBe(false);
    });

    it('should allow a hospital admin to verify the doctor', async () => {
      const res = await request(app).post('/api/auth/verify-doctor').set(admin.auth).send({ doctorEnrollmentId: 'doctor_bob' });
      expect(res.status).toBe(200);
      expect(res.body.data.isVerified).toBe(true);
    });

    it('should force the verified doctor to sign in again (old session carried stale privileges)', async () => {
      const stale = await request(app).get('/api/auth/me').set(doctor.auth);
      expect(stale.status).toBe(401);
      doctor = { ...doctor, ...(await relogin(doctor)) };
      const fresh = await request(app).get('/api/auth/me').set(doctor.auth);
      expect(fresh.body.data.isVerified).toBe(true);
    });
  });

  describe('Medical record upload, grant, revoke, and read', () => {
    it('should upload an encrypted record, pin to IPFS, and transact on ledger', async () => {
      const rawEncryptedPayload = Buffer.from('AES_GCM_ENCRYPTED_MOCK_BLOB').toString('base64');
      const mockHash = 'd41d8cd98f00b204e9800998ecf8427e';

      const res = await request(app)
        .post('/api/records/upload')
        .set(patient.auth)
        .send({
          patientEnrollmentId: 'patient_alice',
          recordType: 'LAB_REPORT',
          title: 'Comprehensive Blood Panel',
          fileHash: mockHash,
          encryptedFileBase64: rawEncryptedPayload,
          encryptedSymmetricKey: 'RSA_WRAPPED_AES_KEY_PATIENT',
          iv: 'bW9ja19pdl8xNmJ5dGVz',
          authTag: 'bW9ja19hdXRoX3RhZw==',
          mimeType: 'application/pdf'
        });

      expect(res.status).toBe(201);
      expect(res.body.data.recordId).toBeDefined();
      expect(res.body.data.ipfsCid).toMatch(/^Qm/);
      expect(res.body.data.fileHash).toBe(mockHash);
      expect(res.body.data.metadata.creator_enrollment_id).toBe('patient_alice'); // from the session, not the body

      testRecordId = res.body.data.recordId;
    });

    it('should grant access to the verified doctor with a wrapped AES key', async () => {
      const res = await request(app)
        .post(`/api/records/${testRecordId}/grant`)
        .set(patient.auth)
        .send({
          doctorEnrollmentId: 'doctor_bob',
          encryptedSymmetricKey: 'RSA_WRAPPED_AES_KEY_FOR_DOCTOR',
          iv: 'bW9ja19pdl8xNmJ5dGVz',
          authTag: 'bW9ja19hdXRoX3RhZw==',
          expiresAt: '0'
        });

      expect(res.status).toBe(200);
      expect(res.body.data.accessKey.grantee_enrollment_id).toBe('doctor_bob');
      expect(res.body.data.accessKey.status).toBe('ACTIVE');
    });

    it('should let the granted doctor read the record and verify the hash on the ledger', async () => {
      const res = await request(app).get(`/api/records/${testRecordId}`).set(doctor.auth);

      expect(res.status).toBe(200);
      expect(res.body.data.recordId).toBe(testRecordId);
      expect(res.body.data.encryptedFileBase64).toBeDefined();
      expect(res.body.data.encryptedSymmetricKey).toBe('RSA_WRAPPED_AES_KEY_FOR_DOCTOR');
      expect(res.body.data.ledgerVerification.fileHash).toBeDefined();
    });

    it('should show the doctor only the records shared with them', async () => {
      const res = await request(app).get('/api/records/patient/patient_alice').set(doctor.auth);
      expect(res.status).toBe(200);
      expect(res.body.data.map((r: any) => r.record_id)).toEqual([testRecordId]);
    });

    it('should revoke doctor access', async () => {
      const res = await request(app)
        .post(`/api/records/${testRecordId}/revoke`)
        .set(patient.auth)
        .send({ doctorEnrollmentId: 'doctor_bob' });
      expect(res.status).toBe(200);
    });

    it('should reject read after revocation and hide the record from the doctor listing', async () => {
      const read = await request(app).get(`/api/records/${testRecordId}`).set(doctor.auth);
      expect(read.status).toBe(403);

      const list = await request(app).get('/api/records/patient/patient_alice').set(doctor.auth);
      expect(list.body.data).toEqual([]);
    });
  });

  describe('GET /api/records/:id/audit', () => {
    it('should combine Fabric ledger history and synced audit logs for the owner', async () => {
      const res = await request(app).get(`/api/records/${testRecordId}/audit`).set(patient.auth);

      expect(res.status).toBe(200);
      expect(res.body.data.recordId).toBe(testRecordId);
      expect(Array.isArray(res.body.data.ledgerHistory)).toBe(true);
      expect(Array.isArray(res.body.data.auditLogs)).toBe(true);
      expect(res.body.data.auditLogs.length).toBeGreaterThan(0);
    });
  });
});

async function relogin(user: TestUser) {
  const { login } = await import('./helpers/authHelper');
  const { res } = await login(app, user.enrollmentId, user.signer);
  const token = res.body.data.token as string;
  return { token, auth: { Authorization: `Bearer ${token}` } };
}
