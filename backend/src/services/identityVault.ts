import { DBService, FabricIdentityRow } from '../database/db';
import { EnvelopeEncryptor, loadKekRegistryFromEnv, KekRegistry } from '../security/keyEncryption';
import { HttpError } from '../errors';

export interface StoredIdentity {
  enrollmentId: string;
  mspId: string;
  certificatePem: string;
  privateKeyPem: string;
}

const contextFor = (mspId: string, enrollmentId: string) => `ehr-identity:v1:${mspId}:${enrollmentId}`;

/**
 * Protected store for the per-user Fabric identities the backend signs with.
 * Private keys exist in plaintext only transiently in memory while a transaction is being signed.
 */
export class IdentityVault {
  private static registry: KekRegistry | null = null;
  private static encryptorInstance: EnvelopeEncryptor | null = null;

  private static get encryptor(): EnvelopeEncryptor {
    if (!this.encryptorInstance) {
      this.registry = loadKekRegistryFromEnv();
      this.encryptorInstance = new EnvelopeEncryptor(this.registry);
    }
    return this.encryptorInstance;
  }

  /** Test hook: drop cached key material so the next use re-reads configuration. */
  public static reset(): void {
    this.registry = null;
    this.encryptorInstance = null;
  }

  public static async put(identity: StoredIdentity): Promise<void> {
    const blob = await this.encryptor.encrypt(identity.privateKeyPem, contextFor(identity.mspId, identity.enrollmentId));
    await DBService.saveIdentity({
      enrollment_id: identity.enrollmentId,
      msp_id: identity.mspId,
      certificate_pem: identity.certificatePem,
      encrypted_private_key: blob.encrypted,
      wrapped_dek: blob.wrappedDek,
      kek_id: blob.kekId
    });
  }

  public static async get(enrollmentId: string): Promise<StoredIdentity> {
    const row = await DBService.getIdentity(enrollmentId);
    if (!row) {
      throw new HttpError(404, `No Fabric identity is stored for '${enrollmentId}'.`);
    }
    return this.decryptRow(row);
  }

  public static async has(enrollmentId: string): Promise<boolean> {
    return (await DBService.getIdentity(enrollmentId)) !== null;
  }

  public static async delete(enrollmentId: string): Promise<void> {
    await DBService.deleteIdentity(enrollmentId);
  }

  /** After a KEK rotation: re-wrap every data key under the current KEK. Returns the number rewrapped. */
  public static async rewrapAll(): Promise<number> {
    const encryptor = this.encryptor;
    const currentId = this.registry!.current.id;
    let count = 0;
    for (const row of await DBService.listIdentitiesNotUnderKek(currentId)) {
      const next = await encryptor.rewrap(
        { encrypted: row.encrypted_private_key, wrappedDek: row.wrapped_dek, kekId: row.kek_id },
        contextFor(row.msp_id, row.enrollment_id)
      );
      if (!next) continue;
      await DBService.saveIdentity({ ...row, encrypted_private_key: next.encrypted, wrapped_dek: next.wrappedDek, kek_id: next.kekId });
      count++;
    }
    return count;
  }

  private static async decryptRow(row: FabricIdentityRow): Promise<StoredIdentity> {
    const privateKeyPem = await this.encryptor.decrypt(
      { encrypted: row.encrypted_private_key, wrappedDek: row.wrapped_dek, kekId: row.kek_id },
      contextFor(row.msp_id, row.enrollment_id)
    );
    return {
      enrollmentId: row.enrollment_id,
      mspId: row.msp_id,
      certificatePem: row.certificate_pem,
      privateKeyPem
    };
  }
}
