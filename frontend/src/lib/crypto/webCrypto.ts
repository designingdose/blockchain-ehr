/**
 * Browser-native Web Crypto API operations implementing:
 * - Hybrid Envelope Encryption (AES-256-GCM + RSA-2048-OAEP)
 * - Zero Plaintext Health Data On-Chain & Zero Server-Side Private Keys
 * NOTE: This module is browser-only. It must only be used in client components
 *       or dynamically imported with { ssr: false }.
 */

export class WebCryptoService {
  /**
   * Generate an RSA-2048-OAEP key pair for a user during CA enrollment.
   */
  public static async generateRSAKeyPair(): Promise<CryptoKeyPair> {
    return await window.crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true, // extractable
      ['wrapKey', 'unwrapKey']
    );
  }

  /**
   * Export an RSA Public CryptoKey to a standard PEM formatted string.
   */
  public static async exportPublicKeyPEM(key: CryptoKey): Promise<string> {
    const spki = await window.crypto.subtle.exportKey('spki', key);
    const base64 = this.arrayBufferToBase64(spki);
    return `-----BEGIN PUBLIC KEY-----\n${base64.match(/.{1,64}/g)?.join('\n')}\n-----END PUBLIC KEY-----`;
  }

  /**
   * Import a PEM formatted RSA Public Key back to a CryptoKey.
   */
  public static async importPublicKeyPEM(pem: string): Promise<CryptoKey> {
    if (!pem || typeof pem !== 'string') {
      throw new Error('Public key PEM is missing or not a valid string.');
    }
    const pemContents = pem
      .replace(/-----BEGIN PUBLIC KEY-----/, '')
      .replace(/-----END PUBLIC KEY-----/, '')
      .replace(/\s+/g, '');
    const binaryDer = this.base64ToArrayBuffer(pemContents);

    return await window.crypto.subtle.importKey(
      'spki',
      binaryDer,
      {
        name: 'RSA-OAEP',
        hash: 'SHA-256',
      },
      true,
      ['wrapKey']
    );
  }

  /**
   * Generate a unique per-file AES-256-GCM symmetric key.
   */
  public static async generateAESKey(): Promise<CryptoKey> {
    return await window.crypto.subtle.generateKey(
      {
        name: 'AES-GCM',
        length: 256,
      },
      true,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Encrypt a file buffer using AES-256-GCM with a random 12-byte IV.
   */
  public static async encryptFile(
    fileBuffer: ArrayBuffer,
    aesKey: CryptoKey
  ): Promise<{ ciphertextBase64: string; ivBase64: string; authTagBase64: string }> {
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await window.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        tagLength: 128,
      },
      aesKey,
      fileBuffer
    );

    // In Web Crypto, AES-GCM appends the 16-byte authentication tag to the end of the ciphertext
    const encryptedBytes = new Uint8Array(encrypted);
    const authTag = encryptedBytes.slice(encryptedBytes.length - 16);
    const ciphertext = encryptedBytes.slice(0, encryptedBytes.length - 16);

    return {
      ciphertextBase64: this.arrayBufferToBase64(ciphertext.buffer),
      ivBase64: this.arrayBufferToBase64(iv.buffer),
      authTagBase64: this.arrayBufferToBase64(authTag.buffer),
    };
  }

  /**
   * Decrypt ciphertext buffer using AES-256-GCM.
   */
  public static async decryptFile(
    ciphertextBase64: string,
    ivBase64: string,
    authTagBase64: string,
    aesKey: CryptoKey
  ): Promise<ArrayBuffer> {
    const ciphertext = new Uint8Array(this.base64ToArrayBuffer(ciphertextBase64));
    const iv = new Uint8Array(this.base64ToArrayBuffer(ivBase64));
    const authTag = new Uint8Array(this.base64ToArrayBuffer(authTagBase64));

    // Reconstruct Web Crypto expected ciphertext (ciphertext + 16-byte tag)
    const combined = new Uint8Array(ciphertext.length + authTag.length);
    combined.set(ciphertext);
    combined.set(authTag, ciphertext.length);

    return await window.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        tagLength: 128,
      },
      aesKey,
      combined.buffer
    );
  }

  /**
   * Wrap (encrypt) an AES key with an authorized recipient's RSA-OAEP Public Key.
   */
  public static async wrapKey(aesKey: CryptoKey, rsaPublicKey: CryptoKey): Promise<string> {
    const wrapped = await window.crypto.subtle.wrapKey('raw', aesKey, rsaPublicKey, {
      name: 'RSA-OAEP',
    });
    return this.arrayBufferToBase64(wrapped);
  }

  /**
   * Unwrap (decrypt) an AES key using the user's RSA-OAEP Private Key.
   */
  public static async unwrapKey(wrappedKeyBase64: string, rsaPrivateKey: CryptoKey): Promise<CryptoKey> {
    const wrappedBuffer = this.base64ToArrayBuffer(wrappedKeyBase64);
    return await window.crypto.subtle.unwrapKey(
      'raw',
      wrappedBuffer,
      rsaPrivateKey,
      {
        name: 'RSA-OAEP',
      },
      {
        name: 'AES-GCM',
        length: 256,
      },
      true,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Calculate SHA-256 hex checksum of a buffer (asserted against ledger fileHash).
   */
  public static async computeSHA256(buffer: ArrayBuffer): Promise<string> {
    const digest = await window.crypto.subtle.digest('SHA-256', buffer);
    const hashArray = Array.from(new Uint8Array(digest));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  // --- Utility ArrayBuffer / Base64 conversions ---
  // ---------------------------------------------------------------------------
  // Login key: ECDSA P-256. Proves control of an identity without sending any secret.
  // ---------------------------------------------------------------------------

  /**
   * Generate the login signing key pair. The private key is NON-extractable: this browser can use it to
   * sign, but it can never be exported, read by scripts, or sent anywhere. (The public key is always exportable.)
   */
  public static async generateSigningKeyPair(): Promise<CryptoKeyPair> {
    return await window.crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify']
    );
  }

  /**
   * Canonical text signed at login. MUST stay byte-for-byte identical to `buildLoginMessage` in the backend
   * (`backend/src/security/authCrypto.ts`); a golden test on the backend pins the format.
   */
  public static buildLoginMessage(c: {
    id: string;
    nonce: string;
    enrollmentId: string;
    audience: string;
    expiresAt: string;
  }): string {
    return ['EHR-LOGIN-v1', c.id, c.nonce, c.enrollmentId, c.audience, c.expiresAt].join('\n');
  }

  /** ECDSA/SHA-256 signature (IEEE-P1363, base64) over the login message. */
  public static async signLoginChallenge(
    signingPrivateKey: CryptoKey,
    challenge: { id: string; nonce: string; enrollmentId: string; audience: string; expiresAt: string }
  ): Promise<string> {
    const data = new TextEncoder().encode(this.buildLoginMessage(challenge));
    const signature = await window.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingPrivateKey, data);
    return this.arrayBufferToBase64(signature);
  }

  public static arrayBufferToBase64(buffer: ArrayBuffer): string {
    let binary = '';
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary);
  }

  public static base64ToArrayBuffer(base64: string): ArrayBuffer {
    const binary = window.atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }
}
