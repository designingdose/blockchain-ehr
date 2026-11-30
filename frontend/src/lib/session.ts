import { API_BASE } from './config';
import { KeyStore } from './crypto/keyStore';
import { WebCryptoService } from './crypto/webCrypto';
import { SignedInSession, UserProfile } from './types';

/**
 * Challenge-response session.
 *
 *   1. POST /auth/challenge {enrollmentId}        -> single-use challenge from the server
 *   2. sign it with the non-extractable ECDSA key held in IndexedDB (nothing secret is transmitted)
 *   3. POST /auth/login {challengeId, signature}  -> short-lived bearer token
 *
 * The token lives only in memory (never localStorage), so a page reload requires one new sign-in. When it nears
 * expiry the browser silently repeats the handshake with the stored key.
 */
const EARLY_REFRESH_MS = 30_000;
const LAST_IDENTITY_KEY = 'ehr:lastIdentity'; // an ID, not a secret

type Listener = (user: UserProfile | null) => void;

export class Session {
  private static token: string | null = null;
  private static expiresAtMs = 0;
  private static user: UserProfile | null = null;
  private static inflight: Promise<string> | null = null;
  private static listeners = new Set<Listener>();

  public static current(): UserProfile | null {
    return this.user;
  }

  public static lastIdentity(): string | null {
    try {
      return window.localStorage.getItem(LAST_IDENTITY_KEY);
    } catch {
      return null;
    }
  }

  public static onChange(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private static emit(): void {
    this.listeners.forEach((l) => l(this.user));
  }

  private static clear(): void {
    this.token = null;
    this.expiresAtMs = 0;
    this.user = null;
  }

  private static async post<T>(path: string, body: unknown, token?: string): Promise<T> {
    const res = await fetch(`${API_BASE}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body),
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || `Request failed (${res.status})`);
    return json.data as T;
  }

  /** Full handshake for one identity. */
  public static async login(enrollmentId: string): Promise<UserProfile> {
    const signingKey = await KeyStore.getSigningKey(enrollmentId);
    if (!signingKey) {
      throw new Error(
        `This browser has no login key for '${enrollmentId}'. Sign in on the device where you enrolled, or enroll a new identity.`
      );
    }

    const challenge = await this.post<{
      id: string; nonce: string; enrollmentId: string; audience: string; expiresAt: string;
    }>('/auth/challenge', { enrollmentId });

    // Never sign something that is not a login challenge for the identity we asked about.
    const expiresMs = Date.parse(challenge.expiresAt);
    if (challenge.enrollmentId !== enrollmentId || !(expiresMs > Date.now()) || expiresMs - Date.now() > 5 * 60_000) {
      throw new Error('The server returned an unexpected login challenge; refusing to sign it.');
    }

    const signature = await WebCryptoService.signLoginChallenge(signingKey, challenge);
    const session = await this.post<SignedInSession>('/auth/login', { challengeId: challenge.id, signature });

    this.token = session.token;
    this.expiresAtMs = Date.parse(session.expiresAt);
    this.user = session.user;
    try {
      window.localStorage.setItem(LAST_IDENTITY_KEY, enrollmentId);
    } catch {
      /* private mode: fine */
    }
    this.emit();
    return session.user;
  }

  /** A valid token, silently signing in again with the stored key when the current one is (nearly) expired. */
  public static async ensureToken(): Promise<string> {
    if (this.token && this.expiresAtMs - EARLY_REFRESH_MS > Date.now()) return this.token;
    return this.refresh();
  }

  /** Force a new handshake (used after the server answered 401). Concurrent callers share one handshake. */
  public static async refresh(): Promise<string> {
    const id = this.user?.enrollmentId;
    if (!id) throw new Error('Not signed in.');
    if (!this.inflight) {
      this.inflight = this.login(id)
        .then(() => this.token as string)
        .catch((err) => {
          this.clear();
          this.emit(); // the UI returns to the sign-in screen
          throw err;
        })
        .finally(() => {
          this.inflight = null;
        });
    }
    return this.inflight;
  }

  public static async logout(): Promise<void> {
    const token = this.token;
    this.clear();
    this.emit();
    if (token) {
      try {
        await this.post('/auth/logout', {}, token); // revoke server-side; best effort
      } catch {
        /* already expired or offline */
      }
    }
  }
}
