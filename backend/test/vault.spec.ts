import crypto from 'crypto';
import { mockStore } from '../src/database/db';
import { IdentityVault } from '../src/services/identityVault';
import { EnvelopeEncryptor, KekRegistry, LocalKek, loadKekRegistryFromEnv } from '../src/security/keyEncryption';

const b64key = () => crypto.randomBytes(32).toString('base64');
const KEY_PEM = '-----BEGIN PRIVATE KEY-----\nTOP_SECRET_KEY_MATERIAL\n-----END PRIVATE KEY-----';

describe('Envelope encryption', () => {
  const kek = new LocalKek('kek-1', crypto.randomBytes(32));
  const enc = new EnvelopeEncryptor(new KekRegistry(kek));

  it('should round-trip and never expose plaintext in the stored blob', async () => {
    const blob = await enc.encrypt(KEY_PEM, 'ctx-a');
    expect(JSON.stringify(blob)).not.toContain('TOP_SECRET');
    expect(blob.kekId).toBe('kek-1');
    expect(await enc.decrypt(blob, 'ctx-a')).toBe(KEY_PEM);
  });

  it('should use a fresh data key and IV each time', async () => {
    const a = await enc.encrypt(KEY_PEM, 'ctx');
    const b = await enc.encrypt(KEY_PEM, 'ctx');
    expect(a.encrypted).not.toBe(b.encrypted);
    expect(a.wrappedDek).not.toBe(b.wrappedDek);
  });

  it('should bind ciphertext to its owner context (AAD)', async () => {
    const blob = await enc.encrypt(KEY_PEM, 'ehr-identity:v1:HospitalOrgMSP:alice');
    await expect(enc.decrypt(blob, 'ehr-identity:v1:HospitalOrgMSP:mallory')).rejects.toThrow();
  });

  it('should detect tampering with the ciphertext or the wrapped key', async () => {
    const blob = await enc.encrypt(KEY_PEM, 'ctx');
    const flip = (s: string) => {
      const [iv, tag, ct] = s.split('.');
      const bytes = Buffer.from(ct, 'base64');
      bytes[0] ^= 0xff;
      return [iv, tag, bytes.toString('base64')].join('.');
    };
    await expect(enc.decrypt({ ...blob, encrypted: flip(blob.encrypted) }, 'ctx')).rejects.toThrow();
    await expect(enc.decrypt({ ...blob, wrappedDek: flip(blob.wrappedDek) }, 'ctx')).rejects.toThrow();
  });

  it('should fail to decrypt under a different KEK', async () => {
    const blob = await enc.encrypt(KEY_PEM, 'ctx');
    const other = new EnvelopeEncryptor(new KekRegistry(new LocalKek('kek-1', crypto.randomBytes(32))));
    await expect(other.decrypt(blob, 'ctx')).rejects.toThrow();
  });

  it('should reject KEKs that are not exactly 32 bytes and unknown KEK ids', async () => {
    expect(() => new LocalKek('short', Buffer.alloc(16))).toThrow(/32 bytes/);
    const blob = await enc.encrypt(KEY_PEM, 'ctx');
    const registry = new EnvelopeEncryptor(new KekRegistry(new LocalKek('kek-2', crypto.randomBytes(32))));
    await expect(registry.decrypt(blob, 'ctx')).rejects.toThrow(/Unknown KEK 'kek-1'/);
  });

  it('should re-wrap a data key under a new KEK without changing the ciphertext', async () => {
    const oldKek = new LocalKek('kek-1', crypto.randomBytes(32));
    const newKek = new LocalKek('kek-2', crypto.randomBytes(32));
    const blob = await new EnvelopeEncryptor(new KekRegistry(oldKek)).encrypt(KEY_PEM, 'ctx');

    const rotating = new EnvelopeEncryptor(new KekRegistry(newKek, [oldKek]));
    const rewrapped = await rotating.rewrap(blob, 'ctx');
    expect(rewrapped!.kekId).toBe('kek-2');
    expect(rewrapped!.encrypted).toBe(blob.encrypted);
    expect(await rotating.decrypt(rewrapped!, 'ctx')).toBe(KEY_PEM);
    expect(await rotating.rewrap(rewrapped!, 'ctx')).toBeNull();
  });
});

describe('KEK configuration', () => {
  afterEach(() => {
    delete process.env.IDENTITY_KEK;
    delete process.env.IDENTITY_KEK_PREVIOUS;
    delete process.env.ALLOW_MOCKS;
  });

  it('should require a KEK unless mocks are allowed', () => {
    process.env.ALLOW_MOCKS = 'false';
    expect(() => loadKekRegistryFromEnv()).toThrow(/IDENTITY_KEK is not configured/);
  });

  it('should fall back to an ephemeral KEK only when mocks are allowed', () => {
    expect(loadKekRegistryFromEnv().current.id).toBe('ephemeral');
  });

  it('should parse "<id>:<base64>" and previous keys', () => {
    process.env.IDENTITY_KEK = `prod-2:${b64key()}`;
    process.env.IDENTITY_KEK_PREVIOUS = `prod-1:${b64key()}`;
    const registry = loadKekRegistryFromEnv();
    expect(registry.current.id).toBe('prod-2');
    expect(registry.get('prod-1').id).toBe('prod-1');
  });

  it('should reject a malformed KEK', () => {
    process.env.IDENTITY_KEK = 'kek-1:' + Buffer.alloc(10).toString('base64');
    expect(() => loadKekRegistryFromEnv()).toThrow(/32 bytes/);
  });
});

describe('IdentityVault', () => {
  beforeEach(() => {
    mockStore.identities.clear();
    IdentityVault.reset();
    process.env.IDENTITY_KEK = `kek-1:${b64key()}`;
  });
  afterEach(() => {
    IdentityVault.reset();
    delete process.env.IDENTITY_KEK;
    delete process.env.IDENTITY_KEK_PREVIOUS;
  });

  const identity = (id: string) => ({ enrollmentId: id, mspId: 'HospitalOrgMSP', certificatePem: `CERT-${id}`, privateKeyPem: KEY_PEM });

  it('should store the private key encrypted and return it intact', async () => {
    await IdentityVault.put(identity('doc_a'));

    const row = mockStore.identities.get('doc_a')!;
    expect(row.certificate_pem).toBe('CERT-doc_a');
    expect(JSON.stringify(row)).not.toContain('TOP_SECRET');
    expect(JSON.stringify(row)).not.toContain('PRIVATE KEY');

    const loaded = await IdentityVault.get('doc_a');
    expect(loaded.privateKeyPem).toBe(KEY_PEM);
    expect(loaded.certificatePem).toBe('CERT-doc_a');
  });

  it('should return 404 for unknown identities and report presence', async () => {
    await expect(IdentityVault.get('nobody')).rejects.toMatchObject({ status: 404 });
    expect(await IdentityVault.has('nobody')).toBe(false);
    await IdentityVault.put(identity('doc_b'));
    expect(await IdentityVault.has('doc_b')).toBe(true);
  });

  it('should refuse a row that was moved to another user (AAD binding)', async () => {
    await IdentityVault.put(identity('victim'));
    mockStore.identities.set('attacker', { ...mockStore.identities.get('victim')!, enrollment_id: 'attacker' });
    await expect(IdentityVault.get('attacker')).rejects.toThrow();
  });

  it('should replace the identity on re-issue (rotation)', async () => {
    await IdentityVault.put(identity('doc_c'));
    await IdentityVault.put({ ...identity('doc_c'), certificatePem: 'CERT-NEW', privateKeyPem: 'NEW-KEY' });
    const loaded = await IdentityVault.get('doc_c');
    expect(loaded.certificatePem).toBe('CERT-NEW');
    expect(loaded.privateKeyPem).toBe('NEW-KEY');
  });

  it('should delete an identity', async () => {
    await IdentityVault.put(identity('doc_d'));
    await IdentityVault.delete('doc_d');
    expect(await IdentityVault.has('doc_d')).toBe(false);
  });

  it('should rewrap all identities after a KEK rotation and keep them readable', async () => {
    const oldSpec = process.env.IDENTITY_KEK!;
    await IdentityVault.put(identity('u1'));
    await IdentityVault.put(identity('u2'));

    process.env.IDENTITY_KEK = `kek-2:${b64key()}`;
    process.env.IDENTITY_KEK_PREVIOUS = oldSpec;
    IdentityVault.reset();

    expect((await IdentityVault.get('u1')).privateKeyPem).toBe(KEY_PEM); // still readable via previous KEK
    expect(await IdentityVault.rewrapAll()).toBe(2);
    expect(mockStore.identities.get('u1')!.kek_id).toBe('kek-2');
    expect(await IdentityVault.rewrapAll()).toBe(0);

    // The old KEK is no longer needed
    delete process.env.IDENTITY_KEK_PREVIOUS;
    IdentityVault.reset();
    expect((await IdentityVault.get('u2')).privateKeyPem).toBe(KEY_PEM);
  });
});
