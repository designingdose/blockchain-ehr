import { Request, Response, NextFunction } from 'express';
import { AuthContext, AuthService } from '../services/authService';
import { HttpError } from '../errors';

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** Set by `authenticate`. The ONLY trusted source of the caller's identity. */
      auth?: AuthContext;
    }
  }
}

/** Requires `Authorization: Bearer <session token>` and attaches the verified identity as `req.auth`. */
export async function authenticate(req: Request, _res: Response, next: NextFunction): Promise<void> {
  try {
    const header = req.headers.authorization || '';
    const match = /^Bearer ([A-Za-z0-9._-]+)$/.exec(header);
    if (!match) throw new HttpError(401, 'Authentication required.');
    req.auth = await AuthService.authenticate(match[1]);
    next();
  } catch (err) {
    next(err);
  }
}

export function requireRole(...roles: Array<AuthContext['role']>) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.auth) return next(new HttpError(401, 'Authentication required.'));
    if (!roles.includes(req.auth.role)) {
      return next(new HttpError(403, `This action requires one of the roles: ${roles.join(', ')}.`));
    }
    next();
  };
}

/** Doctors and admins act only after hospital verification. */
export function requireVerified(req: Request, _res: Response, next: NextFunction): void {
  if (!req.auth) return next(new HttpError(401, 'Authentication required.'));
  if (!req.auth.isVerified) return next(new HttpError(403, 'Your identity has not been verified yet.'));
  next();
}
