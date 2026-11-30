import { config } from '../config/environment';

/**
 * With a backend signer, the backend is the trust root for the ledger, so live mode requires a properly
 * configured session secret (requests are authenticated by challenge-response login; see AuthService).
 */
export function assertLiveModeSafe(): void {
  if (!config.fabric.liveEnabled) return;
  if (!config.auth.jwtSecretConfigured) {
    throw new Error('FABRIC_LIVE_ENABLED requires AUTH_JWT_SECRET (at least 32 characters) so sessions survive restarts and cannot be forged.');
  }
}
