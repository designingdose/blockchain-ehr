import crypto from 'crypto';

// --- Fabric CA doubles ---------------------------------------------------------------------------
const identityService = { update: jest.fn(), delete: jest.fn() };
const caInstance = {
  enroll: jest.fn(),
  register: jest.fn(),
  reenroll: jest.fn(),
  newIdentityService: jest.fn(() => identityService)
};
jest.mock('fabric-ca-client', () => jest.fn().mockImplementation(() => caInstance));
jest.mock('fabric-common', () => ({
  User: { createUser: jest.fn((name: string, _pw: string, mspid: string, cert: string, key?: string) => ({ name, mspid, cert, key })) }
}));

import { CAService } from '../src/services/caService';
import { IdentityVault } from '../src/services/identityVault';
import { GatewayProvider } from '../src/services/gatewayProvider';
import { DBService, mockStore } from '../src/database/db';

const keyObj = (pem: string) => ({ toBytes: () => pem });
const PEM = '-----BEGIN PUBLIC KEY-----\nRSA\n-----END PUBLIC KEY-----';
const SIGN = '-----BEGIN PUBLIC KEY-----\nSIGNING\n-----END PUBLIC KEY-----';

beforeEach(() => {
  jest.clearAllMocks();
  CAService.reset();
  IdentityVault.reset();
  mockStore.users.clear();
  mockStore.identities.clear();
  process.env.IDENTITY_KEK = `kek-1:${crypto.randomBytes(32).toString('base64')}`;

  // Registrar enrolment first, then user enrolment
  caInstance.enroll.mockImplementation(async (req: any) =>
    req.enrollmentID === 'admin'
      ? { certificate: 'REGISTRAR-CERT', key: keyObj('REGISTRAR-KEY') }
      : { certificate: `CERT-${req.enrollmentID}`, key: keyObj(`PRIVKEY-${req.enrollmentID}`) }
  );
  caInstance.register.mockResolvedValue('secret');
  identityService.update.mockResolvedValue({});
  identityService.delete.mockResolvedValue({});
});

afterEach(() => {
  delete process.env.IDENTITY_KEK;
  delete process.env.ALLOW_MOCKS;
});

describe('CAService.registerAndEnrollUser', () => {
  it('should register with role/verified attributes, enroll, and vault the identity', async () => {
    const result = await CAService.registerAndEnrollUser({ enrollmentId: 'doc_a', role: 'doctor', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN });

    const [req, registrar] = caInstance.register.mock.calls[0];
    expect(req.enrollmentID).toBe('doc_a');
    expect(req.maxEnrollments).toBe(1);
    expect(req.attrs).toEqual([
      { name: 'role', value: 'doctor', ecert: true },
      { name: 'verified', value: 'false', ecert: true }
    ]);
    expect(registrar.key).toBe('REGISTRAR-KEY'); // signed by the bootstrap registrar

    // The enrollment secret is random, single-use, and the same one is used to enroll
    const enrollReq = caInstance.enroll.mock.calls.find(([r]: any) => r.enrollmentID === 'doc_a')[0];
    expect(enrollReq.enrollmentSecret).toBe(req.enrollmentSecret);
    expect(enrollReq.enrollmentSecret).toMatch(/^[0-9a-f]{48}$/);
    expect(enrollReq.attr_reqs.map((a: any) => a.name)).toEqual(['role', 'verified']);

    const stored = await IdentityVault.get('doc_a');
    expect(stored.certificatePem).toBe('CERT-doc_a');
    expect(stored.privateKeyPem).toBe('PRIVKEY-doc_a');
    expect(JSON.stringify(mockStore.identities.get('doc_a'))).not.toContain('PRIVKEY');

    expect(result.certificate).toBe('CERT-doc_a');
    expect(mockStore.users.get('doc_a')!.signing_public_key).toBe(SIGN); // login key kept with the user
    expect(JSON.stringify(result)).not.toContain('PRIVKEY');
    expect(result.isVerified).toBe(false);
    expect(result.mspId).toBe('HospitalOrgMSP');
  });

  it('should register patients as verified in the PatientOrg', async () => {
    const result = await CAService.registerAndEnrollUser({ enrollmentId: 'pat_a', role: 'patient', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN });
    expect(caInstance.register.mock.calls[0][0].attrs[1]).toEqual({ name: 'verified', value: 'true', ecert: true });
    expect(result.mspId).toBe('PatientOrgMSP');
  });

  it('should reject duplicates with 409 before any CA call', async () => {
    await CAService.registerAndEnrollUser({ enrollmentId: 'dup', role: 'patient', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN });
    jest.clearAllMocks();

    await expect(CAService.registerAndEnrollUser({ enrollmentId: 'dup', role: 'patient', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN })).rejects.toMatchObject({ status: 409 });
    expect(caInstance.register).not.toHaveBeenCalled();
    expect(caInstance.enroll).not.toHaveBeenCalled();
  });

  it('should remove the dangling CA identity when enrollment fails after registration', async () => {
    caInstance.enroll.mockImplementation(async (req: any) => {
      if (req.enrollmentID === 'admin') return { certificate: 'R', key: keyObj('RK') };
      throw new Error('enroll boom');
    });
    process.env.ALLOW_MOCKS = 'false';
    jest.spyOn(DBService, 'getUserByEnrollmentId').mockResolvedValue(null);

    await expect(CAService.registerAndEnrollUser({ enrollmentId: 'half', role: 'patient', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN }))
      .rejects.toMatchObject({ status: 503, message: expect.stringContaining('enroll boom') });
    expect(identityService.delete).toHaveBeenCalledWith('half', expect.anything(), true);
    jest.restoreAllMocks();
  });

  it('should fail loudly (503) when the CA is unreachable and mocks are disabled', async () => {
    caInstance.enroll.mockRejectedValue(new Error('ECONNREFUSED'));
    process.env.ALLOW_MOCKS = 'false';
    const getUser = jest.spyOn(DBService, 'getUserByEnrollmentId').mockResolvedValue(null);
    const create = jest.spyOn(DBService, 'createUser');

    await expect(CAService.registerAndEnrollUser({ enrollmentId: 'x', role: 'patient', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN })).rejects.toMatchObject({ status: 503 });
    expect(create).not.toHaveBeenCalled(); // no user row without a real identity
    getUser.mockRestore();
    create.mockRestore();
  });

  it('should fall back to a placeholder (no vault entry) only in mock mode', async () => {
    caInstance.enroll.mockRejectedValue(new Error('ECONNREFUSED'));
    const result = await CAService.registerAndEnrollUser({ enrollmentId: 'demo', role: 'patient', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN });
    expect(result.certificate).toContain('MOCK_FABRIC_X509_CERT');
    expect(await IdentityVault.has('demo')).toBe(false);
  });

  it('should roll the vault entry back if the user row cannot be created', async () => {
    const create = jest.spyOn(DBService, 'createUser').mockRejectedValue(new Error('db down'));
    await expect(CAService.registerAndEnrollUser({ enrollmentId: 'orphan', role: 'patient', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN })).rejects.toThrow('db down');
    expect(await IdentityVault.has('orphan')).toBe(false);
    create.mockRestore();
  });
});

describe('CAService.verifyDoctor (certificate re-issue)', () => {
  beforeEach(async () => {
    await CAService.registerAndEnrollUser({ enrollmentId: 'doc_v', role: 'doctor', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN });
    jest.clearAllMocks();
    caInstance.enroll.mockResolvedValue({ certificate: 'REGISTRAR-CERT', key: keyObj('REGISTRAR-KEY') });
    caInstance.reenroll.mockResolvedValue({ certificate: 'CERT-VERIFIED', key: keyObj('PRIVKEY-VERIFIED') });
    identityService.update.mockResolvedValue({});
  });

  it('should update CA attributes, re-enroll, swap the vault identity, and flag the user verified', async () => {
    const invalidate = jest.spyOn(GatewayProvider, 'invalidate').mockImplementation(() => undefined);

    const user = await CAService.verifyDoctor('doc_v');

    expect(identityService.update.mock.calls[0][0]).toBe('doc_v');
    expect(identityService.update.mock.calls[0][1].attrs).toEqual([
      { name: 'role', value: 'doctor', ecert: true },
      { name: 'verified', value: 'true', ecert: true }
    ]);
    // Re-enroll is signed by the doctor's CURRENT identity and requests both attributes
    const [currentUser, attrReqs] = caInstance.reenroll.mock.calls[0];
    expect(currentUser.cert).toBe('CERT-doc_v');
    expect(currentUser.key).toBe('PRIVKEY-doc_v');
    expect(attrReqs.map((a: any) => a.name)).toEqual(['role', 'verified']);

    const stored = await IdentityVault.get('doc_v');
    expect(stored.certificatePem).toBe('CERT-VERIFIED');
    expect(stored.privateKeyPem).toBe('PRIVKEY-VERIFIED');
    expect(invalidate).toHaveBeenCalledWith('doc_v');
    expect(user!.is_verified).toBe(true);
    invalidate.mockRestore();
  });

  it('should NOT flag the user verified when the CA re-issue fails', async () => {
    identityService.update.mockRejectedValue(new Error('CA says no'));
    await expect(CAService.verifyDoctor('doc_v')).rejects.toMatchObject({ status: 503 });
    expect((await DBService.getUserByEnrollmentId('doc_v'))!.is_verified).toBe(false);
    expect((await IdentityVault.get('doc_v')).certificatePem).toBe('CERT-doc_v'); // unchanged
  });

  it('should require a stored identity when mocks are disabled', async () => {
    mockStore.identities.delete('doc_v');
    process.env.ALLOW_MOCKS = 'false';
    jest.spyOn(DBService, 'getUserByEnrollmentId').mockResolvedValue({ role: 'doctor', msp_id: 'HospitalOrgMSP' } as any);
    jest.spyOn(DBService, 'getIdentity').mockResolvedValue(null);
    await expect(CAService.verifyDoctor('doc_v')).rejects.toMatchObject({ status: 503 });
    jest.restoreAllMocks();
  });

  it('should keep 404/400 semantics for unknown users and non-doctors', async () => {
    await expect(CAService.verifyDoctor('ghost')).rejects.toMatchObject({ status: 404 });
    await CAService.registerAndEnrollUser({ enrollmentId: 'pat_v', role: 'patient', publicKeyPEM: PEM, signingPublicKeyPEM: SIGN });
    await expect(CAService.verifyDoctor('pat_v')).rejects.toMatchObject({ status: 400 });
  });
});
