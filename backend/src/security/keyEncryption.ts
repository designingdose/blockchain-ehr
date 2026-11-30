import crypto from 'crypto';
import { config } from '../config/environment';
import { ServiceUnavailableError } from '../errors';

/**
 * Envelope encryption for Fabric private keys held by the backend.
 *
 *   plaintext --AES-256-GCM(DEK, AAD)--> ciphertext
 *   DEK       --AES-256-GCM(KEK, AAD)--> wrapped DEK
 *
 * - One random data key (DEK) per secret; DEKs are never stored in the clear.
 * - AAD binds every ciphertext to its owner (`msp:enrollmentId`), so a row copied to another user's
 *   record fails authentication instead of silently decrypting.
 * - The KEK is the only long-lived secret. It comes from the environment today; the
 *   `KeyEncryptionKey` interface is the seam for AWS KMS / Vault / an HSM in production.
 */
export interface KeyEncryptionKey {
  readonly id: string;
  wrap(dek: Buffer, aad: Buffer): Promise<string>;
  unwrap(wrapped: string, aad: Buffer): Promise<Buffer>;
}

export interface EncryptedBlob {
  /** `iv.tag.ciphertext` (base64 parts) of the secret under the DEK */
  encrypted: string;
  /** DEK wrapped by the KEK, same encoding */
  wrappedDek: string;
  kekId: string;
}

const ALGORITHM = 'aes-256-gcm';
const IV_BYTES = 12;

function seal(key: Buffer, plaintext: Buffer, aad: Buffer): string {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return [iv, cipher.getAuthTag(), ciphertext].map((b) => b.toString('base64')).join('.');
}

function open(key: Buffer, sealed: string, aad: Buffer): Buffer {
  const parts = sealed.split('.');
  if (parts.length !== 3) throw new Error('Malformed encrypted payload.');
  const [iv, tag, ciphertext] = parts.map((p) => Buffer.from(p, 'base64'));
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export class LocalKek implements KeyEncryptionKey {
  constructor(public readonly id: string, private readonly key: Buffer) {
    if (key.length !== 32) throw new Error(`KEK '${id}' must be exactly 32 bytes (got ${key.length}).`);
  }

  async wrap(dek: Buffer, aad: Buffer): Promise<string> {
    return seal(this.key, dek, aad);
  }

  async unwrap(wrapped: string, aad: Buffer): Promise<Buffer> {
    return open(this.key, wrapped, aad);
  }
}

export class KekRegistry {
  private readonly all = new Map<string, KeyEncryptionKey>();

  constructor(public readonly current: KeyEncryptionKey, previous: KeyEncryptionKey[] = []) {
    this.all.set(current.id, current);
    for (const k of previous) this.all.set(k.id, k);
  }

  get(id: string): KeyEncryptionKey {
    const kek = this.all.get(id);
    if (!kek) {
      throw new Error(`Unknown KEK '${id}'. Add it to IDENTITY_KEK_PREVIOUS to decrypt data encrypted under it.`);
    }
    return kek;
  }
}

function parseKek(spec: string, fallbackId: string): LocalKek {
  const idx = spec.indexOf(':');
  const id = idx > 0 ? spec.slice(0, idx) : fallbackId;
  const b64 = idx > 0 ? spec.slice(idx + 1) : spec;
  return new LocalKek(id, Buffer.from(b64.trim(), 'base64'));
}

export function loadKekRegistryFromEnv(): KekRegistry {
  const { kek, previousKeks } = config.identityVault;

  if (!kek) {
    if (config.allowMocks) {
      console.warn('[IdentityVault] IDENTITY_KEK not set: using an EPHEMERAL key. Stored identities will be unreadable after restart (ALLOW_MOCKS only).');
      return new KekRegistry(new LocalKek('ephemeral', crypto.randomBytes(32)));
    }
    throw new ServiceUnavailableError('IDENTITY_KEK is not configured. Generate one with: openssl rand -base64 32');
  }

  const previous = previousKeks
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s, i) => parseKek(s, `previous-${i + 1}`));

  return new KekRegistry(parseKek(kek, 'kek-1'), previous);
}

export class EnvelopeEncryptor {
  constructor(private readonly registry: KekRegistry) {}

  async encrypt(plaintext: string, context: string): Promise<EncryptedBlob> {
    const aad = Buffer.from(context, 'utf8');
    const dek = crypto.randomBytes(32);
    try {
      const encrypted = seal(dek, Buffer.from(plaintext, 'utf8'), aad);
      const wrappedDek = await this.registry.current.wrap(dek, aad);
      return { encrypted, wrappedDek, kekId: this.registry.current.id };
    } finally {
      dek.fill(0);
    }
  }

  async decrypt(blob: EncryptedBlob, context: string): Promise<string> {
    const aad = Buffer.from(context, 'utf8');
    const dek = await this.registry.get(blob.kekId).unwrap(blob.wrappedDek, aad);
    try {
      return open(dek, blob.encrypted, aad).toString('utf8');
    } finally {
      dek.fill(0);
    }
  }

  /** Re-wraps the DEK under the current KEK without touching the ciphertext. Null if already current. */
  async rewrap(blob: EncryptedBlob, context: string): Promise<EncryptedBlob | null> {
    if (blob.kekId === this.registry.current.id) return null;
    const aad = Buffer.from(context, 'utf8');
    const dek = await this.registry.get(blob.kekId).unwrap(blob.wrappedDek, aad);
    try {
      return { encrypted: blob.encrypted, wrappedDek: await this.registry.current.wrap(dek, aad), kekId: this.registry.current.id };
    } finally {
      dek.fill(0);
    }
  }
}
