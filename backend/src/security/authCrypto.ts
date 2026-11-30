import crypto from 'crypto';
import { HttpError } from '../errors';

/**
 * Login proof: the browser signs a server-issued challenge with an ECDSA P-256 key that never leaves it.
 * Wire formats are the Web Crypto defaults so the browser needs no extra libraries:
 *   public key  = SPKI (PEM)
 *   signature   = IEEE-P1363 (r || s, 64 bytes), base64, ECDSA with SHA-256
 */

export interface LoginChallenge {
  id: string;
  nonce: string;
  enrollmentId: string;
  audience: string;
  expiresAt: string; // ISO-8601
}

export const LOGIN_MESSAGE_PREFIX = 'EHR-LOGIN-v1';

/**
 * Canonical bytes that get signed. The prefix gives domain separation (the key can never be tricked into
 * signing something that looks like another protocol's message), and the enrollment ID, audience and expiry
 * bind the signature to one user, this service and this moment.
 * The frontend (`WebCryptoService.buildLoginMessage`) must produce exactly the same string.
 */
export function buildLoginMessage(c: LoginChallenge): Buffer {
  return Buffer.from([LOGIN_MESSAGE_PREFIX, c.id, c.nonce, c.enrollmentId, c.audience, c.expiresAt].join('\n'), 'utf8');
}

/** Parses and validates a client-supplied signing public key; returns it normalised to SPKI PEM. */
export function normalizeSigningPublicKey(pem: unknown): string {
  if (typeof pem !== 'string' || pem.length > 2000) {
    throw new HttpError(400, 'signingPublicKeyPEM is required.');
  }
  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey(pem);
  } catch {
    throw new HttpError(400, 'signingPublicKeyPEM is not a valid public key.');
  }
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new HttpError(400, 'signingPublicKeyPEM must be an ECDSA P-256 public key.');
  }
  return key.export({ type: 'spki', format: 'pem' }).toString();
}

export function verifyLoginSignature(publicKeyPem: string, message: Buffer, signatureB64: string): boolean {
  try {
    const signature = Buffer.from(signatureB64, 'base64');
    if (signature.length !== 64) return false;
    return crypto.verify(
      'sha256',
      message,
      { key: crypto.createPublicKey(publicKeyPem), dsaEncoding: 'ieee-p1363' },
      signature
    );
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------
// Minimal HS256 JWT (no dependency). Strict: only {alg:HS256, typ:JWT} is accepted, never "none".
// ---------------------------------------------------------------------------------------------

const b64u = (input: Buffer | string) => Buffer.from(input).toString('base64url');
const HEADER = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));

export function signJwt(payload: Record<string, unknown>, secret: string): string {
  const body = b64u(JSON.stringify(payload));
  const signature = crypto.createHmac('sha256', secret).update(`${HEADER}.${body}`).digest('base64url');
  return `${HEADER}.${body}.${signature}`;
}

export function verifyJwt<T extends Record<string, any>>(token: string, secret: string, nowMs: number = Date.now()): T {
  const parts = typeof token === 'string' ? token.split('.') : [];
  if (parts.length !== 3) throw new Error('Malformed token.');
  const [header, body, signature] = parts;

  if (header !== HEADER) throw new Error('Unsupported token header.');

  const expected = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest();
  const actual = Buffer.from(signature, 'base64url');
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    throw new Error('Invalid token signature.');
  }

  const claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as T;
  if (typeof claims.exp !== 'number' || claims.exp * 1000 <= nowMs) throw new Error('Token expired.');
  if (typeof claims.nbf === 'number' && claims.nbf * 1000 > nowMs) throw new Error('Token not yet valid.');
  return claims;
}
