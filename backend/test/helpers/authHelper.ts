import { webcrypto } from 'crypto';
import request from 'supertest';
import { buildLoginMessage } from '../../src/security/authCrypto';

const subtle = webcrypto.subtle;

export interface TestSigner {
  privateKey: webcrypto.CryptoKey;
  publicKeyPEM: string;
}

export const RSA_PEM = (tag = 'RSA') => `-----BEGIN PUBLIC KEY-----\n${tag}\n-----END PUBLIC KEY-----`;

/** Mirrors the browser: ECDSA P-256 with a NON-extractable private key. */
export async function newSigner(): Promise<TestSigner> {
  const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const spki = Buffer.from(await subtle.exportKey('spki', pair.publicKey)).toString('base64');
  return {
    privateKey: pair.privateKey,
    publicKeyPEM: `-----BEGIN PUBLIC KEY-----\n${spki.match(/.{1,64}/g)!.join('\n')}\n-----END PUBLIC KEY-----`
  };
}

export async function sign(signer: TestSigner, message: Buffer): Promise<string> {
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signer.privateKey, message);
  return Buffer.from(sig).toString('base64');
}

export async function login(app: any, enrollmentId: string, signer: TestSigner) {
  const ch = await request(app).post('/api/auth/challenge').send({ enrollmentId });
  const challenge = ch.body.data;
  const signature = await sign(signer, buildLoginMessage(challenge));
  const res = await request(app).post('/api/auth/login').send({ challengeId: challenge.id, signature });
  return { res, challenge, signature };
}

export interface TestUser {
  enrollmentId: string;
  role: string;
  signer: TestSigner;
  token: string;
  auth: { Authorization: string };
}

/** Self-enrol (as the browser would) and log in through the real challenge-response flow. */
export async function registerAndLogin(app: any, enrollmentId: string, role: 'patient' | 'doctor' | 'admin', fullName?: string): Promise<TestUser> {
  const signer = await newSigner();
  const enrolled = await request(app).post('/api/auth/enroll').send({
    enrollmentId,
    role,
    publicKeyPEM: RSA_PEM(enrollmentId),
    signingPublicKeyPEM: signer.publicKeyPEM,
    fullName: fullName || enrollmentId
  });
  if (enrolled.status !== 201) throw new Error(`enroll failed: ${enrolled.status} ${JSON.stringify(enrolled.body)}`);

  const { res } = await login(app, enrollmentId, signer);
  if (res.status !== 200) throw new Error(`login failed: ${res.status} ${JSON.stringify(res.body)}`);
  const token = res.body.data.token as string;
  return { enrollmentId, role, signer, token, auth: { Authorization: `Bearer ${token}` } };
}
