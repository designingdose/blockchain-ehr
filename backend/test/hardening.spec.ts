import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';
import { app } from '../src/index';
import { Database } from '../src/config/database';
import { DBService, mockStore } from '../src/database/db';
import { ConflictError } from '../src/errors';
import { AuthService } from '../src/services/authService';
import { newSigner, registerAndLogin } from './helpers/authHelper';

const PEM = (tag: string) => `-----BEGIN PUBLIC KEY-----\n${tag}\n-----END PUBLIC KEY-----`;

describe('Enrollment integrity (no identity or key replacement)', () => {
  const enrollRaw = async (enrollmentId: string, role: string, rsaTag: string) =>
    request(app).post('/api/auth/enroll').send({
      enrollmentId, role, publicKeyPEM: PEM(rsaTag), signingPublicKeyPEM: (await newSigner()).publicKeyPEM
    });

  it('should reject re-enrollment of an existing ID with 409 and keep the original keys', async () => {
    const victim = await registerAndLogin(app, 'victim_vic', 'patient');
    const before = mockStore.users.get('victim_vic')!.signing_public_key;

    const attack = await enrollRaw('victim_vic', 'patient', 'ATTACKER_KEY');
    expect(attack.status).toBe(409);

    const stored = await request(app).get('/api/auth/user/victim_vic').set(victim.auth);
    expect(stored.status).toBe(200);
    expect(stored.body.data.publicKeyPEM).toContain('victim_vic');
    expect(stored.body.data.publicKeyPEM).not.toContain('ATTACKER_KEY');
    expect(mockStore.users.get('victim_vic')!.signing_public_key).toBe(before); // login key not replaceable either
  });

  it('should not let a re-enrollment reset a verified doctor to unverified', async () => {
    const admin = await registerAndLogin(app, 'admin_root', 'admin');
    await registerAndLogin(app, 'doc_dana', 'doctor');
    expect((await request(app).post('/api/auth/verify-doctor').set(admin.auth).send({ doctorEnrollmentId: 'doc_dana' })).status).toBe(200);

    expect((await enrollRaw('doc_dana', 'doctor', 'EVIL')).status).toBe(409);
    expect(mockStore.users.get('doc_dana')!.is_verified).toBe(true);
  });

  it('should return 404 / 400 when verifying an unknown user or a non-doctor', async () => {
    const admin = await registerAndLogin(app, 'admin_two', 'admin');
    const missing = await request(app).post('/api/auth/verify-doctor').set(admin.auth).send({ doctorEnrollmentId: 'ghost' });
    expect(missing.status).toBe(404);

    const notDoctor = await request(app).post('/api/auth/verify-doctor').set(admin.auth).send({ doctorEnrollmentId: 'victim_vic' });
    expect(notDoctor.status).toBe(400);
  });

  it('should list doctors in the camelCase shape the frontend consumes, without signing keys', async () => {
    const viewer = await registerAndLogin(app, 'viewer_pat', 'patient');
    const res = await request(app).get('/api/auth/doctors').set(viewer.auth);
    expect(res.status).toBe(200);
    const dana = res.body.data.find((d: any) => d.enrollmentId === 'doc_dana');
    expect(dana).toBeDefined();
    expect(dana.isVerified).toBe(true);
    expect(dana.mspId).toBe('HospitalOrgMSP');
    expect(dana.publicKeyPEM).toContain('doc_dana');
    expect(res.body.data.every((d: any) => d.role === 'doctor')).toBe(true);
    expect(JSON.stringify(res.body)).not.toMatch(/signing/i);
  });
});

describe('Mock fallbacks are opt-in, never silent', () => {
  afterEach(() => {
    delete process.env.ALLOW_MOCKS;
  });

  it('should report whether mocks are active on /health', async () => {
    expect((await request(app).get('/health')).body.mocks).toBe(true); // NODE_ENV=test
    process.env.ALLOW_MOCKS = 'false';
    expect((await request(app).get('/health')).body.mocks).toBe(false);
  });

  it('should FAIL (not fake success) when IPFS is unreachable and mocks are disabled', async () => {
    process.env.ALLOW_MOCKS = 'false';
    // Mocks are off, so the in-memory session store is off too: authenticate via a stubbed session.
    const auth = jest.spyOn(AuthService, 'authenticate').mockResolvedValue({
      enrollmentId: 'victim_vic', role: 'patient', mspId: 'PatientOrgMSP', isVerified: true, sid: 's'
    });
    const before = mockStore.records.size;

    const res = await request(app)
      .post('/api/records/upload')
      .set('Authorization', 'Bearer stub.token.value')
      .send({
        fileHash: 'abc',
        encryptedFileBase64: Buffer.from('blob').toString('base64'),
        encryptedSymmetricKey: 'k',
        iv: 'iv',
        authTag: 'tag'
      });

    expect(res.status).toBe(503);
    expect(res.body.error).toMatch(/IPFS unavailable/);
    expect(mockStore.records.size).toBe(before); // nothing was fabricated
    auth.mockRestore();
  });

  it('should refuse to run without a Fabric gateway when mocks are disabled', async () => {
    process.env.ALLOW_MOCKS = 'false';
    const { ContractService } = await import('../src/services/contractService');
    await expect(ContractService.getRecordHistory('rec_x')).rejects.toThrow(/Fabric gateway is not configured/);
  });

  it('should surface database failures instead of falling back to memory when mocks are disabled', async () => {
    process.env.ALLOW_MOCKS = 'false';
    const spy = jest.spyOn(Database, 'query').mockRejectedValue(new Error('connection refused'));
    await expect(DBService.listPatientRecords('victim_vic')).rejects.toThrow(/connection refused/);
    spy.mockRestore();
  });
});

describe('DBService against a live (mocked) Postgres', () => {
  afterEach(() => jest.restoreAllMocks());

  it('should return an empty list for a patient with no rows, not mock data', async () => {
    // Seed the in-memory store so a wrongful fallback would be visible
    mockStore.records.set('seed', { patient_enrollment_id: 'nobody_here' } as any);
    jest.spyOn(Database, 'query').mockResolvedValue({ rows: [] } as any);
    expect(await DBService.listPatientRecords('nobody_here')).toEqual([]);
  });

  it('should return null for an unknown user instead of consulting the in-memory store', async () => {
    mockStore.users.set('only_in_memory', { enrollment_id: 'only_in_memory' } as any);
    jest.spyOn(Database, 'query').mockResolvedValue({ rows: [] } as any);
    expect(await DBService.getUserByEnrollmentId('only_in_memory')).toBeNull();
  });

  it('should translate a unique-violation into a ConflictError', async () => {
    jest.spyOn(Database, 'query').mockRejectedValue(Object.assign(new Error('dup'), { code: '23505' }));
    await expect(
      DBService.createUser({ enrollment_id: 'x', msp_id: 'm', role: 'patient', public_key: 'k', is_verified: true })
    ).rejects.toBeInstanceOf(ConflictError);
  });

  it('should never use ON CONFLICT DO UPDATE when creating users', async () => {
    const spy = jest.spyOn(Database, 'query').mockResolvedValue({ rows: [{ enrollment_id: 'x' }] } as any);
    await DBService.createUser({ enrollment_id: 'x', msp_id: 'm', role: 'patient', public_key: 'k', is_verified: true });
    expect(String(spy.mock.calls[0][0])).not.toMatch(/ON CONFLICT/i);
  });

  it('should refresh iv and auth_tag when an access key is upserted', async () => {
    const spy = jest.spyOn(Database, 'query').mockResolvedValue({ rows: [{}] } as any);
    await DBService.saveAccessKey({
      record_id: 'r', grantee_enrollment_id: 'g', encrypted_symmetric_key: 'k', iv: 'iv', auth_tag: 't', status: 'ACTIVE'
    });
    expect(String(spy.mock.calls[0][0])).toMatch(/iv = EXCLUDED\.iv/);
    expect(String(spy.mock.calls[0][0])).toMatch(/auth_tag = EXCLUDED\.auth_tag/);
  });
});

describe('Migration runner', () => {
  const makeClient = (alreadyApplied: string[], failOn?: string) => {
    const calls: string[] = [];
    const client = {
      query: jest.fn(async (sql: string) => {
        calls.push(sql.trim().split('\n')[0].trim());
        if (/SELECT name FROM schema_migrations/.test(sql)) {
          return { rows: alreadyApplied.map((name) => ({ name })) };
        }
        if (failOn && sql.includes(failOn)) throw new Error('syntax error');
        return { rows: [] };
      }),
      release: jest.fn()
    };
    return { client, calls };
  };

  const withDir = (files: Record<string, string>): string => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mig-'));
    for (const [name, sql] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), sql);
    return dir;
  };

  const loadWith = async (client: any) => {
    jest.resetModules();
    jest.doMock('../src/config/database', () => ({ pool: { connect: async () => client } }));
    return (await import('../src/database/migrate')).runMigrations;
  };

  afterEach(() => {
    jest.dontMock('../src/config/database');
    jest.resetModules();
  });

  it('should apply pending migrations in order, each in a transaction, and skip applied ones', async () => {
    const dir = withDir({ '002_b.sql': '-- b', '001_a.sql': '-- a', '003_c.sql': '-- c', 'notes.txt': 'ignored' });
    const { client, calls } = makeClient(['001_a.sql']);
    const runMigrations = await loadWith(client);

    expect(await runMigrations(dir)).toEqual(['002_b.sql', '003_c.sql']);
    expect(calls.filter((c) => c === 'BEGIN')).toHaveLength(2);
    expect(calls.filter((c) => c === 'COMMIT')).toHaveLength(2);
    expect(calls).not.toContain('-- a');
    expect(client.release).toHaveBeenCalled();
  });

  it('should roll back, stop, and release the connection when a migration fails', async () => {
    const dir = withDir({ '001_a.sql': '-- ok', '002_bad.sql': 'BROKEN SQL', '003_c.sql': '-- never' });
    const { client, calls } = makeClient([], 'BROKEN SQL');
    const runMigrations = await loadWith(client);

    await expect(runMigrations(dir)).rejects.toThrow(/Migration 002_bad\.sql failed: syntax error/);
    expect(calls).toContain('ROLLBACK');
    expect(calls).not.toContain('-- never');
    expect(client.release).toHaveBeenCalled();
  });

  it('should ship the real initial schema as a discoverable migration', () => {
    const real = path.resolve(__dirname, '../src/database/migrations');
    expect(fs.readdirSync(real).filter((f) => f.endsWith('.sql'))).toContain('001_initial_schema.sql');
  });
});

describe('Admin enrollment gate and enrollment input rules', () => {
  afterEach(() => {
    delete process.env.ALLOW_MOCKS;
    delete process.env.ADMIN_BOOTSTRAP_TOKEN;
  });

  let adminBody: any;
  beforeAll(async () => {
    adminBody = { enrollmentId: 'root_admin', role: 'admin', publicKeyPEM: PEM('ADMIN'), signingPublicKeyPEM: (await newSigner()).publicKeyPEM };
  });

  it('should refuse admin enrollment without a bootstrap token when mocks are off', async () => {
    process.env.ALLOW_MOCKS = 'false';
    const none = await request(app).post('/api/auth/enroll').send(adminBody);
    expect(none.status).toBe(403);

    process.env.ADMIN_BOOTSTRAP_TOKEN = 'correct-horse';
    const wrong = await request(app).post('/api/auth/enroll').set('x-bootstrap-token', 'wrong').send(adminBody);
    expect(wrong.status).toBe(403);
  });

  it('should refuse admin enrollment when no bootstrap token is configured at all', async () => {
    process.env.ALLOW_MOCKS = 'false';
    const res = await request(app).post('/api/auth/enroll').set('x-bootstrap-token', '').send(adminBody);
    expect(res.status).toBe(403);
  });

  it('should let a correct token through the gate', async () => {
    process.env.ALLOW_MOCKS = 'false';
    process.env.ADMIN_BOOTSTRAP_TOKEN = 'correct-horse';
    const res = await request(app).post('/api/auth/enroll').set('x-bootstrap-token', 'correct-horse').send(adminBody);
    expect(res.status).not.toBe(403); // proceeds to the CA/DB layer (unavailable in unit tests)
  });

  it('should reject enrollment IDs that the chaincode would refuse', async () => {
    for (const bad of ['has space', 'a/b', 'x'.repeat(129)]) {
      const res = await request(app).post('/api/auth/enroll').send({ enrollmentId: bad, role: 'patient', publicKeyPEM: PEM('K'), signingPublicKeyPEM: adminBody.signingPublicKeyPEM });
      expect(res.status).toBe(400);
    }
  });
});
