/**
 * IndexedDB store for the user's browser-held private keys:
 *   - privateKey         RSA-OAEP: unwraps the per-file AES keys (decrypts medical files)
 *   - signingPrivateKey  ECDSA P-256, NON-extractable: signs the login challenge
 * Neither key is ever sent to the server. Keys are saved only AFTER the server accepted the enrollment, so a
 * failed or duplicate enrollment can never overwrite keys that protect existing records.
 * NOTE: All methods guard against SSR (Node.js) environments where indexedDB is unavailable.
 */

const DB_NAME = 'FabricEHR_KeyStore';
const STORE_NAME = 'user_keys';
const DB_VERSION = 2; // v2 adds signingPrivateKey (same object store, so v1 records stay readable)

interface StoredIdentity {
  enrollmentId: string;
  privateKey: CryptoKey;
  signingPrivateKey?: CryptoKey;
}

export class KeyStore {
  private static openDB(): Promise<IDBDatabase> {
    if (typeof window === 'undefined' || typeof indexedDB === 'undefined') {
      return Promise.reject(new Error('IndexedDB is not available in this environment (SSR).'));
    }
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME, { keyPath: 'enrollmentId' });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  private static async read(enrollmentId: string): Promise<StoredIdentity | null> {
    const db = await this.openDB();
    return new Promise((resolve, reject) => {
      const req = db.transaction(STORE_NAME, 'readonly').objectStore(STORE_NAME).get(enrollmentId);
      req.onsuccess = () => resolve((req.result as StoredIdentity) || null);
      req.onerror = () => reject(req.error);
    });
  }

  public static async saveIdentity(
    enrollmentId: string,
    keys: { privateKey: CryptoKey; signingPrivateKey: CryptoKey }
  ): Promise<void> {
    const db = await this.openDB();
    return new Promise((resolve, reject) => {
      const req = db.transaction(STORE_NAME, 'readwrite').objectStore(STORE_NAME).put({ enrollmentId, ...keys });
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  }

  public static async getPrivateKey(enrollmentId: string): Promise<CryptoKey | null> {
    return (await this.read(enrollmentId))?.privateKey ?? null;
  }

  public static async getSigningKey(enrollmentId: string): Promise<CryptoKey | null> {
    return (await this.read(enrollmentId))?.signingPrivateKey ?? null;
  }

  /** Identities that have a login key on this device (used to offer "sign in as ..."). */
  public static async listSignInIdentities(): Promise<string[]> {
    const db = await this.openDB();
    return new Promise((resolve, reject) => {
      const req = db.transaction(STORE_NAME, 'readonly').objectStore(STORE_NAME).getAll();
      req.onsuccess = () =>
        resolve(((req.result as StoredIdentity[]) || []).filter((r) => !!r.signingPrivateKey).map((r) => r.enrollmentId).sort());
      req.onerror = () => reject(req.error);
    });
  }
}
