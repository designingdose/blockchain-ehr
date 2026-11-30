import crypto, { webcrypto } from 'crypto';
import request from 'supertest';
import { app } from '../src/index';
import { mockStore } from '../src/database/db';
import { config } from '../src/config/environment';
import { buildLoginMessage, signJwt, verifyJwt, normalizeSigningPublicKey } from '../src/security/authCrypto';
import { rateLimit } from '../src/middlewares/rateLimit';
import { newSigner, sign, login, registerAndLogin, RSA_PEM, TestUser } from './helpers/authHelper';

const b64u = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

describe('Login message format (shared contract with the frontend)', () => {
  it('should build the exact canonical string the browser signs', () => {
    const message = buildLoginMessage({
      id: 'c-1', nonce: 'abcd', enrollmentId: 'patient_alice', audience: 'ehr-api', expiresAt: '2026-11-29T10:00:00.000Z'
    }).toString('utf8');
    expect(message).toBe('EHR-LOGIN-v1\nc-1\nabcd\npatient_alice\nehr-api\n2026-11-29T10:00:00.000Z');
  });
});

describe('Signing public key validation at enrollment', () => {
  const enroll = (id: string, key: unknown) =>
    request(app).post('/api/auth/enroll').send({ enrollmentId: id, role: 'patient', publicKeyPEM: RSA_PEM(), signingPublicKeyPEM: key });

  it('should require a signing key', async () => {
    expect((await enroll('no_key', undefined)).status).toBe(400);
  });

  it('should reject non-keys, RSA keys and other curves', async () => {
    expect((await enroll('bad1', 'not a key')).status).toBe(400);

    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const rsaRes = await enroll('bad2', rsa);
    expect(rsaRes.status).toBe(400);
    expect(rsaRes.body.error).toMatch(/P-256/);

    const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey.export({ type: 'spki', format: 'pem' }).toString();
    expect((await enroll('bad3', p384)).status).toBe(400);
    expect(mockStore.users.has('bad3')).toBe(false);
  });

  it('should accept a browser-generated key and store it normalised', async () => {
    const signer = await newSigner();
    const res = await enroll('good_key', signer.publicKeyPEM);
    expect(res.status).toBe(201);
    expect(JSON.stringify(res.body)).not.toContain('signing'); // never echoed back
    expect(normalizeSigningPublicKey(signer.publicKeyPEM)).toContain('BEGIN PUBLIC KEY');
  });
});

describe('Challenge-response login', () => {
  let alice: TestUser;
  beforeAll(async () => {
    alice = await registerAndLogin(app, 'login_alice', 'patient');
  });

  it('should issue a challenge bound to the user, this service and a short expiry', async () => {
    const res = await request(app).post('/api/auth/challenge').send({ enrollmentId: 'login_alice' });
    expect(res.status).toBe(200);
    const c = res.body.data;
    expect(c.enrollmentId).toBe('login_alice');
    expect(c.audience).toBe(config.auth.audience);
    expect(c.nonce).toMatch(/^[0-9a-f]{64}$/);
    const ttl = Date.parse(c.expiresAt) - Date.now();
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(config.auth.challengeTtlSeconds * 1000);
  });

  it('should return a differently random nonce each time', async () => {
    const a = await request(app).post('/api/auth/challenge').send({ enrollmentId: 'login_alice' });
    const b = await request(app).post('/api/auth/challenge').send({ enrollmentId: 'login_alice' });
    expect(a.body.data.nonce).not.toBe(b.body.data.nonce);
    expect(a.body.data.id).not.toBe(b.body.data.id);
  });

  it('should log in with a valid signature and return a profile without secrets', async () => {
    const { res } = await login(app, 'login_alice', alice.signer);
    expect(res.status).toBe(200);
    expect(res.body.data.token.split('.')).toHaveLength(3);
    expect(res.body.data.user.enrollmentId).toBe('login_alice');
    expect(JSON.stringify(res.body)).not.toMatch(/signing_public_key|signingPublicKey|PRIVATE/);
    expect(Date.parse(res.body.data.expiresAt)).toBeGreaterThan(Date.now());
  });

  it('should make a challenge single-use: replaying a valid login fails', async () => {
    const { res, challenge, signature } = await login(app, 'login_alice', alice.signer);
    expect(res.status).toBe(200);
    const replay = await request(app).post('/api/auth/login').send({ challengeId: challenge.id, signature });
    expect(replay.status).toBe(401);
  });

  it('should burn the challenge on a bad signature (no second guess)', async () => {
    const attacker = await newSigner();
    const ch = (await request(app).post('/api/auth/challenge').send({ enrollmentId: 'login_alice' })).body.data;

    const bad = await request(app).post('/api/auth/login').send({ challengeId: ch.id, signature: await sign(attacker, buildLoginMessage(ch)) });
    expect(bad.status).toBe(401);

    const good = await request(app).post('/api/auth/login').send({ challengeId: ch.id, signature: await sign(alice.signer, buildLoginMessage(ch)) });
    expect(good.status).toBe(401); // already consumed
  });

  it("should reject another user's key and a signature over different data", async () => {
    const other = await registerAndLogin(app, 'login_other', 'patient');
    const { res } = await login(app, 'login_alice', other.signer);
    expect(res.status).toBe(401);

    const ch = (await request(app).post('/api/auth/challenge').send({ enrollmentId: 'login_alice' })).body.data;
    const wrongMessage = Buffer.from('EHR-LOGIN-v1\nsomething else');
    const forged = await request(app).post('/api/auth/login').send({ challengeId: ch.id, signature: await sign(alice.signer, wrongMessage) });
    expect(forged.status).toBe(401);
  });

  it('should not accept a signature made for a different audience (cross-service replay)', async () => {
    const ch = (await request(app).post('/api/auth/challenge').send({ enrollmentId: 'login_alice' })).body.data;
    const otherService = buildLoginMessage({ ...ch, audience: 'some-other-service' });
    const res = await request(app).post('/api/auth/login').send({ challengeId: ch.id, signature: await sign(alice.signer, otherService) });
    expect(res.status).toBe(401);
  });

  it('should reject an expired challenge', async () => {
    const ch = (await request(app).post('/api/auth/challenge').send({ enrollmentId: 'login_alice' })).body.data;
    mockStore.challenges.get(ch.id)!.expires_at = new Date(Date.now() - 1000);
    const res = await request(app).post('/api/auth/login').send({ challengeId: ch.id, signature: await sign(alice.signer, buildLoginMessage(ch)) });
    expect(res.status).toBe(401);
  });

  it('should not reveal whether an ID exists: unknown users get a normal-looking challenge that cannot be used', async () => {
    const known = (await request(app).post('/api/auth/challenge').send({ enrollmentId: 'login_alice' })).body;
    const unknown = await request(app).post('/api/auth/challenge').send({ enrollmentId: 'nobody_here' });
    expect(unknown.status).toBe(200);
    expect(Object.keys(unknown.body.data).sort()).toEqual(Object.keys(known.data).sort());
    expect(mockStore.challenges.has(unknown.body.data.id)).toBe(false);

    const signer = await newSigner();
    const res = await request(app).post('/api/auth/login').send({
      challengeId: unknown.body.data.id,
      signature: await sign(signer, buildLoginMessage(unknown.body.data))
    });
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('Authentication failed.'); // same message as every other failure
  });

  it('should reject malformed login and challenge requests', async () => {
    expect((await request(app).post('/api/auth/login').send({})).status).toBe(400);
    expect((await request(app).post('/api/auth/login').send({ challengeId: 5, signature: {} })).status).toBe(400);
    expect((await request(app).post('/api/auth/challenge').send({})).status).toBe(400);
    expect((await request(app).post('/api/auth/challenge').send({ enrollmentId: 'a b' })).status).toBe(400);
  });

  it('should reject users who have no signing key (pre-auth accounts)', async () => {
    mockStore.users.set('legacy_user', { enrollment_id: 'legacy_user', msp_id: 'PatientOrgMSP', role: 'patient', public_key: 'k', is_verified: true } as any);
    const ch = (await request(app).post('/api/auth/challenge').send({ enrollmentId: 'legacy_user' })).body.data;
    expect(mockStore.challenges.has(ch.id)).toBe(false);
  });
});

describe('Session tokens', () => {
  let user: TestUser;
  beforeAll(async () => {
    user = await registerAndLogin(app, 'sess_user', 'patient');
  });

  it('should require a bearer token on protected routes', async () => {
    const protectedRoutes: Array<[string, string]> = [
      ['get', '/api/auth/me'], ['post', '/api/auth/logout'], ['post', '/api/auth/verify-doctor'],
      ['get', '/api/auth/doctors'], ['get', '/api/auth/user/sess_user'], ['post', '/api/records/upload'],
      ['post', '/api/records/x/grant'], ['post', '/api/records/x/revoke'], ['get', '/api/records/x'],
      ['get', '/api/records/patient/sess_user'], ['get', '/api/records/x/audit']
    ];
    for (const [method, path] of protectedRoutes) {
      const res = await (request(app) as any)[method](path);
      expect([path, res.status]).toEqual([path, 401]);
    }
  });

  it('should reject malformed Authorization headers', async () => {
    for (const header of ['', 'Bearer', 'Basic abc', `Bearer ${user.token} extra`, 'Bearer a b']) {
      const res = await request(app).get('/api/auth/me').set('Authorization', header);
      expect(res.status).toBe(401);
    }
  });

  it('should accept the token it issued', async () => {
    expect((await request(app).get('/api/auth/me').set(user.auth)).status).toBe(200);
  });

  it('should reject tokens signed with another secret, "alg: none", tampered payloads and expired tokens', async () => {
    const claims = verifyJwt<any>(user.token, config.auth.jwtSecret);

    const wrongSecret = signJwt(claims, 'x'.repeat(40));
    expect((await request(app).get('/api/auth/me').set('Authorization', `Bearer ${wrongSecret}`)).status).toBe(401);

    const none = `${b64u({ alg: 'none', typ: 'JWT' })}.${b64u(claims)}.`;
    expect((await request(app).get('/api/auth/me').set('Authorization', `Bearer ${none}`)).status).toBe(401);

    const [h, , s] = user.token.split('.');
    const escalated = `${h}.${b64u({ ...claims, sub: 'someone_else' })}.${s}`;
    expect((await request(app).get('/api/auth/me').set('Authorization', `Bearer ${escalated}`)).status).toBe(401);

    const expired = signJwt({ ...claims, exp: Math.floor(Date.now() / 1000) - 10 }, config.auth.jwtSecret);
    expect((await request(app).get('/api/auth/me').set('Authorization', `Bearer ${expired}`)).status).toBe(401);
  });

  it('should reject a correctly signed token for the wrong audience or issuer', async () => {
    const claims = verifyJwt<any>(user.token, config.auth.jwtSecret);
    for (const bad of [{ aud: 'other' }, { iss: 'other' }]) {
      const t = signJwt({ ...claims, ...bad }, config.auth.jwtSecret);
      expect((await request(app).get('/api/auth/me').set('Authorization', `Bearer ${t}`)).status).toBe(401);
    }
  });

  it('should reject a valid token whose session was never created or has expired server-side', async () => {
    const claims = verifyJwt<any>(user.token, config.auth.jwtSecret);
    const ghost = signJwt({ ...claims, sid: crypto.randomUUID() }, config.auth.jwtSecret);
    expect((await request(app).get('/api/auth/me').set('Authorization', `Bearer ${ghost}`)).status).toBe(401);

    const fresh = await registerAndLogin(app, 'sess_expiring', 'patient');
    const sid = verifyJwt<any>(fresh.token, config.auth.jwtSecret).sid;
    mockStore.sessions.get(sid)!.expires_at = new Date(Date.now() - 1000);
    expect((await request(app).get('/api/auth/me').set(fresh.auth)).status).toBe(401);
  });

  it('should end the session on logout', async () => {
    const u = await registerAndLogin(app, 'sess_logout', 'patient');
    expect((await request(app).post('/api/auth/logout').set(u.auth)).status).toBe(200);
    expect((await request(app).get('/api/auth/me').set(u.auth)).status).toBe(401);
  });

  it('should use the role from the database, not from the token', async () => {
    const u = await registerAndLogin(app, 'sess_role', 'doctor');
    // The doctor is not verified; a token cannot claim otherwise.
    const res = await request(app).get('/api/auth/me').set(u.auth);
    expect(res.body.data.isVerified).toBe(false);
  });

  it('should send no-store and nosniff headers and no X-Powered-By', async () => {
    const res = await request(app).get('/api/auth/me').set(user.auth);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-powered-by']).toBeUndefined();
  });
});

describe('CORS', () => {
  it('should allow the configured frontend origin and not others', async () => {
    const ok = await request(app).options('/api/auth/login').set('Origin', 'http://localhost:3000').set('Access-Control-Request-Method', 'POST');
    expect(ok.headers['access-control-allow-origin']).toBe('http://localhost:3000');
    expect(ok.headers['access-control-allow-headers']).toMatch(/Authorization/i);

    const bad = await request(app).options('/api/auth/login').set('Origin', 'https://evil.example').set('Access-Control-Request-Method', 'POST');
    expect(bad.headers['access-control-allow-origin']).toBeUndefined();
  });
});

describe('Rate limiting', () => {
  const makeApp = (max: number) => {
    const express = require('express');
    const a = express();
    a.use(rateLimit({ windowMs: 60_000, max: () => max }));
    a.get('/', (_req: any, res: any) => res.send('ok'));
    return a;
  };

  it('should answer 429 with Retry-After beyond the limit', async () => {
    const a = makeApp(3);
    for (let i = 0; i < 3; i++) expect((await request(a).get('/')).status).toBe(200);
    const blocked = await request(a).get('/');
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers['retry-after'])).toBeGreaterThan(0);
  });

  it('should start a fresh window after it elapses', async () => {
    const a = makeApp(1);
    const now = jest.spyOn(Date, 'now');
    now.mockReturnValue(1_000_000);
    expect((await request(a).get('/')).status).toBe(200);
    expect((await request(a).get('/')).status).toBe(429);
    now.mockReturnValue(1_000_000 + 61_000);
    expect((await request(a).get('/')).status).toBe(200);
    now.mockRestore();
  });
});

describe('Authentication hygiene of the Web Crypto key', () => {
  it('should produce 64-byte P1363 signatures that the backend verifies (browser parity)', async () => {
    const signer = await newSigner();
    const sig = await sign(signer, Buffer.from('hello'));
    expect(Buffer.from(sig, 'base64')).toHaveLength(64);

    const pub = await webcrypto.subtle.importKey(
      'spki', Buffer.from(signer.publicKeyPEM.replace(/-----[^-]+-----|\s/g, ''), 'base64'),
      { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']
    );
    expect(pub.extractable).toBe(true); // the public key is always exportable
    await expect(webcrypto.subtle.exportKey('pkcs8', signer.privateKey)).rejects.toThrow(); // the private key is not
  });
});
