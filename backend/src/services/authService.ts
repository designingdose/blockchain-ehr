import crypto from 'crypto';
import { config } from '../config/environment';
import { DBService } from '../database/db';
import { HttpError } from '../errors';
import { buildLoginMessage, signJwt, verifyJwt, verifyLoginSignature, LoginChallenge } from '../security/authCrypto';

export interface AuthContext {
  enrollmentId: string;
  role: 'patient' | 'doctor' | 'admin';
  mspId: string;
  isVerified: boolean;
  sid: string;
}

export interface ChallengeResponse extends LoginChallenge {}

const authFailed = () => new HttpError(401, 'Authentication failed.');

export class AuthService {
  /**
   * Issues a single-use login challenge. The response is identical in shape for unknown users (a decoy
   * that is simply never stored), so this endpoint cannot be used to discover which IDs exist.
   */
  public static async issueChallenge(enrollmentId: string): Promise<ChallengeResponse> {
    const expiresAt = new Date(Date.now() + config.auth.challengeTtlSeconds * 1000);
    const challenge: ChallengeResponse = {
      id: crypto.randomUUID(),
      nonce: crypto.randomBytes(32).toString('hex'),
      enrollmentId,
      audience: config.auth.audience,
      expiresAt: expiresAt.toISOString()
    };

    const user = await DBService.getUserByEnrollmentId(enrollmentId);
    if (user && user.signing_public_key) {
      await DBService.createChallenge({ id: challenge.id, enrollment_id: enrollmentId, nonce: challenge.nonce, expires_at: expiresAt });
    }

    // Opportunistic housekeeping; never blocks or fails a login.
    if (Math.random() < 0.02) DBService.purgeExpiredAuth().catch(() => undefined);

    return challenge;
  }

  /**
   * Verifies the signed challenge and opens a session.
   * The challenge is consumed BEFORE the signature is checked, so a challenge can never be replayed or
   * brute-forced: one attempt per challenge, success or not. All failures look the same to the caller.
   */
  public static async login(challengeId: unknown, signatureB64: unknown) {
    if (typeof challengeId !== 'string' || typeof signatureB64 !== 'string') {
      throw new HttpError(400, 'challengeId and signature are required.');
    }

    const row = await DBService.consumeChallenge(challengeId);
    if (!row) throw authFailed();

    const user = await DBService.getUserByEnrollmentId(row.enrollment_id);
    if (!user || !user.signing_public_key) throw authFailed();

    const message = buildLoginMessage({
      id: row.id,
      nonce: row.nonce,
      enrollmentId: row.enrollment_id,
      audience: config.auth.audience,
      expiresAt: row.expires_at.toISOString()
    });
    if (!verifyLoginSignature(user.signing_public_key, message, signatureB64)) throw authFailed();

    const now = Math.floor(Date.now() / 1000);
    const exp = now + config.auth.sessionTtlSeconds;
    const sid = crypto.randomUUID();
    await DBService.createSession({ sid, enrollment_id: user.enrollment_id, expires_at: new Date(exp * 1000) });

    const token = signJwt(
      { iss: config.auth.issuer, aud: config.auth.audience, sub: user.enrollment_id, sid, iat: now, exp },
      config.auth.jwtSecret
    );

    return { token, expiresAt: new Date(exp * 1000).toISOString(), user };
  }

  /** Validates a bearer token AND the server-side session; role/verification come from the DB, not the token. */
  public static async authenticate(token: string): Promise<AuthContext> {
    let claims: Record<string, any>;
    try {
      claims = verifyJwt(token, config.auth.jwtSecret);
    } catch {
      throw new HttpError(401, 'Invalid or expired session.');
    }
    if (claims.iss !== config.auth.issuer || claims.aud !== config.auth.audience || typeof claims.sid !== 'string') {
      throw new HttpError(401, 'Invalid or expired session.');
    }

    const session = await DBService.getActiveSession(claims.sid);
    if (!session || session.enrollment_id !== claims.sub) {
      throw new HttpError(401, 'Invalid or expired session.');
    }

    return {
      enrollmentId: session.enrollment_id,
      role: session.role as AuthContext['role'],
      mspId: session.msp_id,
      isVerified: session.is_verified,
      sid: session.sid
    };
  }

  public static async logout(sid: string): Promise<void> {
    await DBService.revokeSession(sid);
  }
}
