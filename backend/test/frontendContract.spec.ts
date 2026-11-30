import { webcrypto } from 'crypto';
import request from 'supertest';

// The frontend's WebCryptoService expects a browser-style `window.crypto`; Node's Web Crypto is the same API.
(global as any).window = { crypto: webcrypto, btoa: globalThis.btoa, atob: globalThis.atob };
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { WebCryptoService } = require('../../frontend/src/lib/crypto/webCrypto');

import { app } from '../src/index';
import { buildLoginMessage, normalizeSigningPublicKey, verifyLoginSignature } from '../src/security/authCrypto';

/**
 * Contract test: the REAL browser code (frontend/src/lib/crypto/webCrypto.ts) against the REAL backend.
 * If either side changes the key format, signature encoding or signed message, this fails.
 */
describe('Frontend <-> backend login contract', () => {
  const challenge = {
    id: 'c-1',
    nonce: 'ab'.repeat(32),
    enrollmentId: 'patient_alice',
    audience: 'ehr-api',
    expiresAt: '2026-11-29T10:00:00.000Z'
  };

  it('should build the identical login message on both sides', () => {
    expect(WebCryptoService.buildLoginMessage(challenge)).toBe(buildLoginMessage(challenge).toString('utf8'));
  });

  it('should generate a non-extractable P-256 key whose PEM the backend accepts', async () => {
    const pair = await WebCryptoService.generateSigningKeyPair();
    expect(pair.privateKey.extractable).toBe(false);
    await expect(webcrypto.subtle.exportKey('pkcs8', pair.privateKey)).rejects.toThrow();

    const pem = await WebCryptoService.exportPublicKeyPEM(pair.publicKey);
    expect(normalizeSigningPublicKey(pem)).toContain('BEGIN PUBLIC KEY');
  });

  it('should produce signatures the backend verifies, and not for other messages', async () => {
    const pair = await WebCryptoService.generateSigningKeyPair();
    const pem = await WebCryptoService.exportPublicKeyPEM(pair.publicKey);
    const signature = await WebCryptoService.signLoginChallenge(pair.privateKey, challenge);

    expect(verifyLoginSignature(pem, buildLoginMessage(challenge), signature)).toBe(true);
    expect(verifyLoginSignature(pem, buildLoginMessage({ ...challenge, nonce: 'cd'.repeat(32) }), signature)).toBe(false);
  });

  it('should complete enroll -> challenge -> sign -> login using only frontend crypto', async () => {
    const rsa = await WebCryptoService.generateRSAKeyPair();
    const signing = await WebCryptoService.generateSigningKeyPair();

    const enroll = await request(app).post('/api/auth/enroll').send({
      enrollmentId: 'browser_patient',
      role: 'patient',
      publicKeyPEM: await WebCryptoService.exportPublicKeyPEM(rsa.publicKey),
      signingPublicKeyPEM: await WebCryptoService.exportPublicKeyPEM(signing.publicKey)
    });
    expect(enroll.status).toBe(201);

    const ch = (await request(app).post('/api/auth/challenge').send({ enrollmentId: 'browser_patient' })).body.data;
    const signature = await WebCryptoService.signLoginChallenge(signing.privateKey, ch);
    const login = await request(app).post('/api/auth/login').send({ challengeId: ch.id, signature });

    expect(login.status).toBe(200);
    expect(login.body.data.user.enrollmentId).toBe('browser_patient');

    const me = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${login.body.data.token}`);
    expect(me.status).toBe(200);
  });
});
