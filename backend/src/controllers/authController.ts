import crypto from 'crypto';
import { Request, Response, NextFunction } from 'express';
import { CAService } from '../services/caService';
import { AuthService } from '../services/authService';
import { DBService } from '../database/db';
import { config } from '../config/environment';
import { HttpError } from '../errors';
import { normalizeSigningPublicKey } from '../security/authCrypto';

// Same alphabet the chaincode enforces for IDs, so bad IDs are rejected here with a clear 400.
const ID_PATTERN = /^[A-Za-z0-9_.:@-]{1,128}$/;

/** Constant-time comparison of the supplied admin bootstrap token against the configured one. */
function adminTokenValid(supplied: string | undefined): boolean {
  const expected = config.adminBootstrapToken;
  if (!expected || !supplied) return false;
  const a = crypto.createHash('sha256').update(supplied).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

/** Whitelisted public profile. Never exposes signing keys, certificates' private parts or internal ids. */
function publicUser(user: any) {
  if (!user) return user;
  const pem = user.publicKeyPEM || user.publicKey || user.public_key || '';
  return {
    enrollmentId: user.enrollmentId ?? user.enrollment_id,
    mspId: user.mspId ?? user.msp_id,
    role: user.role,
    isVerified: user.isVerified ?? user.is_verified,
    fullName: user.fullName ?? user.full_name,
    publicKeyPEM: pem,
    publicKey: pem,
    public_key: pem
  };
}

export class AuthController {
  /** Public self-registration (patients, doctors). Admins need the operator's bootstrap token. */
  public static async enroll(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const { enrollmentId, role, publicKeyPEM, signingPublicKeyPEM, fullName } = req.body;

      if (!enrollmentId || !role || !publicKeyPEM) {
        res.status(400).json({ error: 'enrollmentId, role, publicKeyPEM and signingPublicKeyPEM are required.' });
        return;
      }
      if (!['doctor', 'patient', 'admin'].includes(role)) {
        res.status(400).json({ error: "role must be one of: 'doctor', 'patient', 'admin'." });
        return;
      }
      if (typeof enrollmentId !== 'string' || !ID_PATTERN.test(enrollmentId)) {
        res.status(400).json({ error: 'enrollmentId must be 1-128 characters of letters, digits, and _ . : @ -' });
        return;
      }
      const signingKey = normalizeSigningPublicKey(signingPublicKeyPEM);

      // Creating admins must not be open to anyone who can reach the API (mock/test mode keeps it open for demos).
      if (role === 'admin' && !config.allowMocks) {
        const supplied = req.headers['x-bootstrap-token'];
        if (!adminTokenValid(Array.isArray(supplied) ? supplied[0] : supplied)) {
          throw new HttpError(403, 'Creating an admin identity requires a valid x-bootstrap-token.');
        }
      }

      const result = await CAService.registerAndEnrollUser({
        enrollmentId,
        role,
        publicKeyPEM,
        signingPublicKeyPEM: signingKey,
        fullName
      });

      res.status(201).json({
        message: 'Identity successfully registered and enrolled with Fabric CA.',
        data: publicUser(result)
      });
    } catch (err: any) {
      Next(err);
    }
  }

  /** Step 1 of login: get a single-use challenge to sign with the browser-held key. */
  public static async challenge(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const { enrollmentId } = req.body;
      if (typeof enrollmentId !== 'string' || !ID_PATTERN.test(enrollmentId)) {
        res.status(400).json({ error: 'enrollmentId is required.' });
        return;
      }
      res.status(200).json({ data: await AuthService.issueChallenge(enrollmentId) });
    } catch (err: any) {
      Next(err);
    }
  }

  /** Step 2 of login: present the signature, receive a short-lived session token. */
  public static async login(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const { challengeId, signature } = req.body;
      const session = await AuthService.login(challengeId, signature);
      res.status(200).json({
        data: { token: session.token, expiresAt: session.expiresAt, user: publicUser(session.user) }
      });
    } catch (err: any) {
      Next(err);
    }
  }

  public static async logout(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      await AuthService.logout(req.auth!.sid);
      res.status(200).json({ message: 'Signed out.' });
    } catch (err: any) {
      Next(err);
    }
  }

  public static async me(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const user = await DBService.getUserByEnrollmentId(req.auth!.enrollmentId);
      res.status(200).json({ data: publicUser(user) });
    } catch (err: any) {
      Next(err);
    }
  }

  /** Admin-only (enforced in the router). */
  public static async verifyDoctor(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const { doctorEnrollmentId } = req.body;
      if (!doctorEnrollmentId) {
        res.status(400).json({ error: 'doctorEnrollmentId is required.' });
        return;
      }

      const user = await CAService.verifyDoctor(doctorEnrollmentId);
      // Their old session token carries stale privileges until it expires; force a fresh login.
      await DBService.revokeSessionsForUser(doctorEnrollmentId);

      res.status(200).json({
        message: `Doctor '${doctorEnrollmentId}' successfully verified by hospital admin.`,
        data: publicUser(user)
      });
    } catch (err: any) {
      Next(err);
    }
  }

  public static async getUser(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const user = await DBService.getUserByEnrollmentId(req.params.enrollmentId);
      if (!user) {
        res.status(404).json({ error: `User '${req.params.enrollmentId}' not found.` });
        return;
      }
      res.status(200).json({ data: publicUser(user) });
    } catch (err: any) {
      Next(err);
    }
  }

  public static async listDoctors(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const doctors = (await DBService.listUsersByRole('doctor')).map(publicUser);
      res.status(200).json({ data: doctors });
    } catch (err: any) {
      Next(err);
    }
  }
}
