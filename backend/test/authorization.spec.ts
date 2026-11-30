import request from 'supertest';
import { app } from '../src/index';
import { mockStore } from '../src/database/db';
import { registerAndLogin, login, TestUser } from './helpers/authHelper';

const payload = (extra: Record<string, unknown> = {}) => ({
  fileHash: 'd41d8cd98f00b204e9800998ecf8427e',
  encryptedFileBase64: Buffer.from('CIPHERTEXT').toString('base64'),
  encryptedSymmetricKey: 'WRAPPED_KEY',
  iv: 'bW9ja19pdl8xNmJ5dGVz',
  authTag: 'bW9ja19hdXRoX3RhZw==',
  title: 'Record',
  ...extra
});

const grantBody = (doctor: string, extra: Record<string, unknown> = {}) => ({
  doctorEnrollmentId: doctor,
  encryptedSymmetricKey: 'WRAPPED_FOR_DOCTOR',
  iv: 'aXY=',
  authTag: 'dGFn',
  expiresAt: '0',
  ...extra
});

describe('Authorization matrix (who may do what to whose records)', () => {
  let alice: TestUser; // patient, owns the record
  let carol: TestUser; // another patient
  let bob: TestUser; // verified doctor, granted access
  let erin: TestUser; // verified doctor, NOT granted
  let dave: TestUser; // unverified doctor
  let root: TestUser; // verified admin
  let recordId: string;

  beforeAll(async () => {
    alice = await registerAndLogin(app, 'z_alice', 'patient');
    carol = await registerAndLogin(app, 'z_carol', 'patient');
    root = await registerAndLogin(app, 'z_root', 'admin');
    bob = await registerAndLogin(app, 'z_bob', 'doctor');
    erin = await registerAndLogin(app, 'z_erin', 'doctor');
    dave = await registerAndLogin(app, 'z_dave', 'doctor');

    for (const d of ['z_bob', 'z_erin']) {
      await request(app).post('/api/auth/verify-doctor').set(root.auth).send({ doctorEnrollmentId: d }); // revokes their sessions
    }
    bob = { ...bob, ...(await relogin(bob)) };
    erin = { ...erin, ...(await relogin(erin)) };

    const up = await request(app).post('/api/records/upload').set(alice.auth).send(payload());
    recordId = up.body.data.recordId;
    const g = await request(app).post(`/api/records/${recordId}/grant`).set(alice.auth).send(grantBody('z_bob'));
    expect(g.status).toBe(200);
  });

  describe('upload', () => {
    it('should stop a patient uploading for someone else', async () => {
      const res = await request(app).post('/api/records/upload').set(carol.auth).send(payload({ patientEnrollmentId: 'z_alice' }));
      expect(res.status).toBe(403);
    });

    it('should let a patient omit patientEnrollmentId (it is always themselves)', async () => {
      const res = await request(app).post('/api/records/upload').set(carol.auth).send(payload());
      expect(res.status).toBe(201);
      expect(res.body.data.metadata.patient_enrollment_id).toBe('z_carol');
    });

    it('should let a verified doctor upload for an enrolled patient, recording the doctor as creator', async () => {
      const res = await request(app).post('/api/records/upload').set(bob.auth).send(payload({ patientEnrollmentId: 'z_alice' }));
      expect(res.status).toBe(201);
      expect(res.body.data.metadata.creator_enrollment_id).toBe('z_bob');
      expect(res.body.data.metadata.patient_enrollment_id).toBe('z_alice');
    });

    it('should reject doctor uploads for unknown patients or non-patients', async () => {
      expect((await request(app).post('/api/records/upload').set(bob.auth).send(payload({ patientEnrollmentId: 'nobody' }))).status).toBe(400);
      expect((await request(app).post('/api/records/upload').set(bob.auth).send(payload({ patientEnrollmentId: 'z_erin' }))).status).toBe(400);
      expect((await request(app).post('/api/records/upload').set(bob.auth).send(payload())).status).toBe(400);
    });

    it('should reject unverified doctors and admins', async () => {
      expect((await request(app).post('/api/records/upload').set(dave.auth).send(payload({ patientEnrollmentId: 'z_alice' }))).status).toBe(403);
      expect((await request(app).post('/api/records/upload').set(root.auth).send(payload({ patientEnrollmentId: 'z_alice' }))).status).toBe(403);
    });

    it('should validate the record id', async () => {
      const res = await request(app).post('/api/records/upload').set(alice.auth).send(payload({ recordId: 'bad id/../x' }));
      expect(res.status).toBe(400);
    });
  });

  describe('reading', () => {
    it('should let the owner and the granted doctor read, and nobody else', async () => {
      expect((await request(app).get(`/api/records/${recordId}`).set(alice.auth)).status).toBe(200);
      expect((await request(app).get(`/api/records/${recordId}`).set(bob.auth)).status).toBe(200);

      for (const who of [carol, erin, dave, root]) {
        const res = await request(app).get(`/api/records/${who.enrollmentId === 'z_root' ? recordId : recordId}`).set(who.auth);
        expect([who.enrollmentId, res.status]).toEqual([who.enrollmentId, 403]);
      }
    });

    it('should ignore caller identity claimed in the query string or headers', async () => {
      const res = await request(app)
        .get(`/api/records/${recordId}`)
        .query({ callerEnrollmentId: 'z_alice', callerRole: 'patient' })
        .set(carol.auth)
        .set('x-enrollment-id', 'z_alice')
        .set('x-role', 'patient');
      expect(res.status).toBe(403);
    });

    it('should stop honouring an expired grant', async () => {
      const up = await request(app).post('/api/records/upload').set(alice.auth).send(payload());
      const id = up.body.data.recordId;
      const soon = new Date(Date.now() + 60_000).toISOString();
      expect((await request(app).post(`/api/records/${id}/grant`).set(alice.auth).send(grantBody('z_bob', { expiresAt: soon }))).status).toBe(200);
      expect((await request(app).get(`/api/records/${id}`).set(bob.auth)).status).toBe(200);

      mockStore.accessKeys.get(`${id}_z_bob`)!.expires_at = new Date(Date.now() - 1000);
      expect((await request(app).get(`/api/records/${id}`).set(bob.auth)).status).toBe(403);
      const list = await request(app).get('/api/records/patient/z_alice').set(bob.auth);
      expect(list.body.data.map((r: any) => r.record_id)).not.toContain(id);
    });
  });

  describe('listing', () => {
    it('should let patients list only their own records', async () => {
      expect((await request(app).get('/api/records/patient/z_alice').set(alice.auth)).status).toBe(200);
      expect((await request(app).get('/api/records/patient/z_alice').set(carol.auth)).status).toBe(403);
    });

    it('should show a doctor only records granted to them', async () => {
      const bobList = await request(app).get('/api/records/patient/z_alice').set(bob.auth);
      expect(bobList.body.data.map((r: any) => r.record_id)).toContain(recordId);
      expect(bobList.body.data.every((r: any) => r.patient_enrollment_id === 'z_alice')).toBe(true);

      const erinList = await request(app).get('/api/records/patient/z_alice').set(erin.auth);
      expect(erinList.body.data).toEqual([]);
    });

    it('should refuse unverified doctors and allow verified admins', async () => {
      expect((await request(app).get('/api/records/patient/z_alice').set(dave.auth)).status).toBe(403);
      const admin = await request(app).get('/api/records/patient/z_alice').set(root.auth);
      expect(admin.status).toBe(200);
      expect(admin.body.data.length).toBeGreaterThanOrEqual(1);
    });
  });

  describe('grant and revoke', () => {
    it('should be owner-only', async () => {
      for (const who of [carol, bob, erin, root]) {
        const grant = await request(app).post(`/api/records/${recordId}/grant`).set(who.auth).send(grantBody('z_erin'));
        const revoke = await request(app).post(`/api/records/${recordId}/revoke`).set(who.auth).send({ doctorEnrollmentId: 'z_bob' });
        expect([who.enrollmentId, grant.status, revoke.status]).toEqual([who.enrollmentId, 403, 403]);
      }
      expect(mockStore.accessKeys.get(`${recordId}_z_bob`)!.status).toBe('ACTIVE'); // untouched by the attempts
    });

    it('should not let a patient spoof the owner via the request body', async () => {
      const res = await request(app)
        .post(`/api/records/${recordId}/grant`)
        .set(carol.auth)
        .send(grantBody('z_erin', { callerEnrollmentId: 'z_alice', patientEnrollmentId: 'z_alice' }));
      expect(res.status).toBe(403);
    });

    it('should 404 for unknown records and validate the grantee and expiry', async () => {
      expect((await request(app).post('/api/records/rec_missing/grant').set(alice.auth).send(grantBody('z_erin'))).status).toBe(404);
      expect((await request(app).post(`/api/records/${recordId}/grant`).set(alice.auth).send(grantBody('z_carol'))).status).toBe(400); // not a doctor
      expect((await request(app).post(`/api/records/${recordId}/grant`).set(alice.auth).send(grantBody('nobody'))).status).toBe(400);
      expect((await request(app).post(`/api/records/${recordId}/grant`).set(alice.auth).send(grantBody('z_erin', { expiresAt: 'soon' }))).status).toBe(400);
      expect((await request(app).post(`/api/records/${recordId}/grant`).set(alice.auth).send(grantBody('z_erin', { expiresAt: '2001-01-01T00:00:00Z' }))).status).toBe(400);
      expect(mockStore.accessKeys.has(`${recordId}_z_erin`)).toBe(false);
    });
  });

  describe('audit trail', () => {
    it('should be visible to the owner, a granted doctor and a verified admin only', async () => {
      for (const who of [alice, bob, root]) {
        expect((await request(app).get(`/api/records/${recordId}/audit`).set(who.auth)).status).toBe(200);
      }
      for (const who of [carol, erin, dave]) {
        const res = await request(app).get(`/api/records/${recordId}/audit`).set(who.auth);
        expect([who.enrollmentId, res.status]).toEqual([who.enrollmentId, 403]);
      }
      expect((await request(app).get('/api/records/rec_missing/audit').set(alice.auth)).status).toBe(404);
    });
  });

  describe('administration', () => {
    it('should reserve doctor verification for verified admins', async () => {
      for (const who of [alice, bob, dave]) {
        const res = await request(app).post('/api/auth/verify-doctor').set(who.auth).send({ doctorEnrollmentId: 'z_dave' });
        expect([who.enrollmentId, res.status]).toEqual([who.enrollmentId, 403]);
      }
      expect(mockStore.users.get('z_dave')!.is_verified).toBe(false);
    });

    it('should expose public profiles only (no login keys)', async () => {
      const res = await request(app).get('/api/auth/user/z_bob').set(alice.auth);
      expect(res.status).toBe(200);
      expect(res.body.data.role).toBe('doctor');
      expect(JSON.stringify(res.body)).not.toMatch(/signing/i);
    });
  });
});

async function relogin(user: TestUser) {
  const { res } = await login(app, user.enrollmentId, user.signer);
  const token = res.body.data.token as string;
  return { token, auth: { Authorization: `Bearer ${token}` } };
}
