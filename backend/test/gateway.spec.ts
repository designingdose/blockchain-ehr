import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

// --- Fabric gateway / gRPC doubles (the real gateway library is ESM-only) -------------------------
const gatewayClose = jest.fn();
const fakeContract = (tag: string) => ({ tag, submitTransaction: jest.fn(), evaluateTransaction: jest.fn() });
const connectMock = jest.fn((opts: any) => {
  const contract = fakeContract(opts.identity.mspId);
  return { close: gatewayClose, getNetwork: jest.fn(() => ({ getContract: jest.fn(() => contract) })), opts };
});
const signerMock = jest.fn((key: any) => ({ signer: true, key }));
jest.mock('@hyperledger/fabric-gateway', () => ({
  connect: (opts: any) => connectMock(opts),
  signers: { newPrivateKeySigner: (k: any) => signerMock(k) }
}));
const grpcClientCtor = jest.fn();
jest.mock('@grpc/grpc-js', () => ({
  Client: function (this: any, endpoint: string, creds: any, opts: any) {
    grpcClientCtor(endpoint, creds, opts);
    this.close = jest.fn();
  },
  credentials: { createSsl: jest.fn((cert: Buffer) => ({ ssl: cert.toString() })) }
}));

import { GatewayProvider } from '../src/services/gatewayProvider';
import { IdentityVault } from '../src/services/identityVault';
import { ContractService } from '../src/services/contractService';
import { config } from '../src/config/environment';
import { mockStore } from '../src/database/db';

const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const KEY_PEM = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

let tlsDir: string;

beforeAll(() => {
  tlsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tls-'));
  for (const msp of ['HospitalOrgMSP', 'PatientOrgMSP']) {
    const file = path.join(tlsDir, `${msp}.crt`);
    fs.writeFileSync(file, `TLS-ROOT-${msp}`);
    config.peers[msp].tlsCertPath = file;
  }
});

beforeEach(async () => {
  GatewayProvider.closeAll(); // close leftovers from the previous test first...
  jest.clearAllMocks(); // ...then reset counters
  IdentityVault.reset();
  mockStore.identities.clear();
  process.env.IDENTITY_KEK = `kek-1:${crypto.randomBytes(32).toString('base64')}`;
  process.env.FABRIC_LIVE_ENABLED = 'true';
  process.env.AUTH_JWT_SECRET = 'j'.repeat(40);
  await IdentityVault.put({ enrollmentId: 'doc_1', mspId: 'HospitalOrgMSP', certificatePem: 'CERT-doc_1', privateKeyPem: KEY_PEM });
  await IdentityVault.put({ enrollmentId: 'pat_1', mspId: 'PatientOrgMSP', certificatePem: 'CERT-pat_1', privateKeyPem: KEY_PEM });
});

afterEach(() => {
  delete process.env.IDENTITY_KEK;
  delete process.env.FABRIC_LIVE_ENABLED;
  delete process.env.AUTH_JWT_SECRET;
  (GatewayProvider as any).MAX_ENTRIES = 200;
});

describe('GatewayProvider (backend signer)', () => {
  it('should connect as the user: their certificate, their private key, their org peer over TLS', async () => {
    await GatewayProvider.contractFor('doc_1');

    const opts = connectMock.mock.calls[0][0];
    expect(opts.identity.mspId).toBe('HospitalOrgMSP');
    expect(opts.identity.credentials.toString()).toBe('CERT-doc_1');
    expect(signerMock).toHaveBeenCalledTimes(1);
    expect(signerMock.mock.calls[0][0].type).toBe('private'); // a real KeyObject decrypted from the vault

    expect(grpcClientCtor).toHaveBeenCalledWith(
      config.peers.HospitalOrgMSP.endpoint,
      { ssl: 'TLS-ROOT-HospitalOrgMSP' },
      { 'grpc.ssl_target_name_override': config.peers.HospitalOrgMSP.hostAlias }
    );
  });

  it("should route each user through their own organisation's peer", async () => {
    await GatewayProvider.contractFor('pat_1');
    expect(grpcClientCtor.mock.calls[0][0]).toBe(config.peers.PatientOrgMSP.endpoint);
    expect(connectMock.mock.calls[0][0].identity.mspId).toBe('PatientOrgMSP');
  });

  it('should cache per user, coalesce concurrent opens, and share one gRPC channel per org', async () => {
    const [a, b] = await Promise.all([GatewayProvider.contractFor('doc_1'), GatewayProvider.contractFor('doc_1')]);
    expect(a).toBe(b);
    await GatewayProvider.contractFor('doc_1');
    expect(connectMock).toHaveBeenCalledTimes(1);

    await IdentityVault.put({ enrollmentId: 'doc_2', mspId: 'HospitalOrgMSP', certificatePem: 'CERT-doc_2', privateKeyPem: KEY_PEM });
    await GatewayProvider.contractFor('doc_2');
    expect(connectMock).toHaveBeenCalledTimes(2);
    expect(grpcClientCtor).toHaveBeenCalledTimes(1); // both doctors share the Hospital peer channel
  });

  it('should close the connection and reconnect after invalidation (e.g. certificate re-issue)', async () => {
    await GatewayProvider.contractFor('doc_1');
    GatewayProvider.invalidate('doc_1');
    expect(gatewayClose).toHaveBeenCalledTimes(1);
    await GatewayProvider.contractFor('doc_1');
    expect(connectMock).toHaveBeenCalledTimes(2);
  });

  it('should expire cached connections after the TTL', async () => {
    const now = jest.spyOn(Date, 'now');
    now.mockReturnValue(1_000_000);
    await GatewayProvider.contractFor('doc_1');
    now.mockReturnValue(1_000_000 + GatewayProvider.TTL_MS + 1);
    await GatewayProvider.contractFor('doc_1');
    expect(connectMock).toHaveBeenCalledTimes(2);
    expect(gatewayClose).toHaveBeenCalledTimes(1);
    now.mockRestore();
  });

  it('should evict the oldest connection when the cache is full', async () => {
    (GatewayProvider as any).MAX_ENTRIES = 1;
    await GatewayProvider.contractFor('doc_1');
    await GatewayProvider.contractFor('pat_1');
    expect(gatewayClose).toHaveBeenCalledTimes(1);
  });

  it('should fail with 404 for users with no vaulted identity and 503 for a missing peer TLS cert', async () => {
    await expect(GatewayProvider.contractFor('ghost')).rejects.toMatchObject({ status: 404 });

    const original = config.peers.HospitalOrgMSP.tlsCertPath;
    config.peers.HospitalOrgMSP.tlsCertPath = '/nonexistent/ca.crt';
    await expect(GatewayProvider.contractFor('doc_1')).rejects.toMatchObject({ status: 503 });
    config.peers.HospitalOrgMSP.tlsCertPath = original;
  });

  it('should refuse live mode without a strong session secret', async () => {
    delete process.env.AUTH_JWT_SECRET;
    await expect(GatewayProvider.contractFor('doc_1')).rejects.toThrow(/requires AUTH_JWT_SECRET/);
    process.env.AUTH_JWT_SECRET = 'too-short';
    await expect(GatewayProvider.contractFor('doc_1')).rejects.toThrow(/requires AUTH_JWT_SECRET/);
    expect(connectMock).not.toHaveBeenCalled();
  });
});

describe('ContractService live path', () => {
  const contract = fakeContract('live');
  const asBytes = (o: unknown) => Buffer.from(JSON.stringify(o));

  beforeEach(() => {
    jest.spyOn(GatewayProvider, 'contractFor').mockResolvedValue(contract as any);
    contract.submitTransaction.mockReset();
    contract.evaluateTransaction.mockReset();
  });
  afterEach(() => jest.restoreAllMocks());

  it("should submit as the caller's own identity", async () => {
    contract.submitTransaction.mockResolvedValue(asBytes({ recordId: 'r1' }));
    await ContractService.registerRecord({
      recordId: 'r1', patientEnrollmentId: 'pat_1', ipfsCid: 'cid', fileHash: 'h', recordType: 'LAB',
      callerEnrollmentId: 'pat_1', callerMSP: 'PatientOrgMSP'
    });
    expect(GatewayProvider.contractFor).toHaveBeenCalledWith('pat_1');
    expect(contract.submitTransaction).toHaveBeenCalledWith('RegisterRecord', 'r1', 'pat_1', 'cid', 'h', 'LAB');
  });

  it('should use evaluate for history and pass the caller through', async () => {
    contract.evaluateTransaction.mockResolvedValue(asBytes([{ txId: 't' }]));
    expect(await ContractService.getRecordHistory('r1', 'doc_1')).toEqual([{ txId: 't' }]);
    expect(GatewayProvider.contractFor).toHaveBeenCalledWith('doc_1');
  });

  it('should demand a caller identity in live mode (401)', async () => {
    await expect(ContractService.getRecordHistory('r1')).rejects.toMatchObject({ status: 401 });
  });

  it('should map chaincode failures to HTTP statuses', async () => {
    const cases: Array<[string, number]> = [
      ['Access Denied: Caller is not permitted', 403],
      ["Record with ID 'r1' already exists.", 409],
      ["Medical record with ID 'r1' does not exist on ledger.", 404]
    ];
    for (const [message, status] of cases) {
      contract.submitTransaction.mockRejectedValue(Object.assign(new Error('endorse failed'), { details: [{ message }] }));
      await expect(
        ContractService.grantAccess({ recordId: 'r1', doctorEnrollmentId: 'd', callerEnrollmentId: 'pat_1' })
      ).rejects.toMatchObject({ status });
    }
  });

  it('should rethrow unknown gateway errors untouched', async () => {
    const boom = new Error('UNAVAILABLE: peer down');
    contract.submitTransaction.mockRejectedValue(boom);
    await expect(
      ContractService.revokeAccess({ recordId: 'r1', doctorEnrollmentId: 'd', callerEnrollmentId: 'pat_1' })
    ).rejects.toBe(boom);
  });
});
