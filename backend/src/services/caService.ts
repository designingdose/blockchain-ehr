import crypto from 'crypto';
import fs from 'fs';
import FabricCAServices from 'fabric-ca-client';
import { User } from 'fabric-common';
import { config } from '../config/environment';
import { DBService, UserRow } from '../database/db';
import { ConflictError, HttpError, ServiceUnavailableError } from '../errors';
import { IdentityVault } from './identityVault';

export interface EnrollResult {
  enrollmentId: string;
  mspId: string;
  role: string;
  isVerified: boolean;
  certificate: string;
  publicKey: string;
  publicKeyPEM: string;
}

type Role = 'doctor' | 'patient' | 'admin';

const ATTR_REQS = [
  { name: 'role', optional: false },
  { name: 'verified', optional: false }
];

const attrsFor = (role: string, verified: boolean) => [
  { name: 'role', value: role, ecert: true },
  { name: 'verified', value: String(verified), ecert: true }
];

const REGISTRAR_TTL_MS = 30 * 60 * 1000;

export class CAService {
  private static cas = new Map<string, FabricCAServices>();
  private static registrars = new Map<string, { user: any; expiresAt: number }>();

  /** Test hook. */
  public static reset(): void {
    this.cas.clear();
    this.registrars.clear();
  }

  private static tlsOptionsFor(mspId: string): { verify: boolean; trustedRoots: string[] } {
    const { tlsCertPath } = config.registrarFor(mspId);
    if (fs.existsSync(tlsCertPath)) {
      return { verify: true, trustedRoots: [fs.readFileSync(tlsCertPath, 'utf8')] };
    }
    if (process.env.NODE_ENV === 'production') {
      throw new ServiceUnavailableError(`CA TLS certificate not found at ${tlsCertPath}; refusing to connect without verification.`);
    }
    return { verify: false, trustedRoots: [] }; // local development only
  }

  public static getCA(mspId: string): FabricCAServices {
    let ca = this.cas.get(mspId);
    if (!ca) {
      const hospital = mspId === 'HospitalOrgMSP';
      ca = new FabricCAServices(
        hospital ? config.fabric.caHospitalUrl : config.fabric.caPatientUrl,
        this.tlsOptionsFor(mspId),
        hospital ? config.fabric.caHospitalName : config.fabric.caPatientName
      );
      this.cas.set(mspId, ca);
    }
    return ca;
  }

  /** The backend's registrar (CA bootstrap admin) for one organisation, enrolled on demand and cached. */
  private static async getRegistrar(mspId: string): Promise<any> {
    const cached = this.registrars.get(mspId);
    if (cached && cached.expiresAt > Date.now()) return cached.user;

    const { id, secret } = config.registrarFor(mspId);
    const enrollment = await this.getCA(mspId).enroll({ enrollmentID: id, enrollmentSecret: secret });
    const user = User.createUser(id, '', mspId, enrollment.certificate, enrollment.key.toBytes());
    this.registrars.set(mspId, { user, expiresAt: Date.now() + REGISTRAR_TTL_MS });
    return user;
  }

  public static mspForRole(role: Role): string {
    return role === 'patient' ? 'PatientOrgMSP' : 'HospitalOrgMSP';
  }

  /**
   * Registers a user with the Fabric CA (role + verified embedded as X.509 attributes), enrolls them,
   * and keeps the resulting signing identity in the encrypted identity vault. The enrollment secret is
   * random, single-use and discarded; the private key never leaves the vault in plaintext.
   * The user's RSA public key (for file-key wrapping) goes to PostgreSQL.
   */
  public static async registerAndEnrollUser(params: {
    enrollmentId: string;
    role: Role;
    publicKeyPEM: string;
    signingPublicKeyPEM: string;
    fullName?: string;
  }): Promise<EnrollResult> {
    const { enrollmentId, role, publicKeyPEM, signingPublicKeyPEM, fullName } = params;
    const mspId = this.mspForRole(role);
    const isVerified = role !== 'doctor'; // doctors need admin verification

    // Refuse to touch an existing identity BEFORE any CA side effect (see DBService.createUser).
    if (await DBService.getUserByEnrollmentId(enrollmentId)) {
      throw new ConflictError(`Identity '${enrollmentId}' is already enrolled.`);
    }

    let certificatePEM = `-----BEGIN CERTIFICATE-----\nMOCK_FABRIC_X509_CERT_${enrollmentId}_ROLE_${role.toUpperCase()}\n-----END CERTIFICATE-----`;
    let privateKeyPem: string | null = null;

    try {
      const ca = this.getCA(mspId);
      const registrar = await this.getRegistrar(mspId);
      const secret = crypto.randomBytes(24).toString('hex');

      await ca.register(
        { enrollmentID: enrollmentId, enrollmentSecret: secret, role: 'client', affiliation: '', maxEnrollments: 1, attrs: attrsFor(role, isVerified) },
        registrar
      );

      try {
        const enrollment = await ca.enroll({ enrollmentID: enrollmentId, enrollmentSecret: secret, attr_reqs: ATTR_REQS });
        certificatePEM = enrollment.certificate;
        privateKeyPem = enrollment.key.toBytes();
      } catch (enrollErr) {
        // Registered but not enrolled: the secret is already discarded, so remove the dangling CA identity.
        try {
          await (ca.newIdentityService() as any).delete(enrollmentId, registrar, true);
        } catch {
          /* best effort; requires the CA to allow identity removal */
        }
        throw enrollErr;
      }
    } catch (err) {
      if (!config.allowMocks) {
        throw new ServiceUnavailableError(`Fabric CA enrollment failed: ${(err as Error).message}`);
      }
      // Local demo / tests only: continue with a placeholder certificate and no signing identity.
      console.info(`[CAService] MOCK identity for '${enrollmentId}' (MSP: ${mspId}, role: ${role})`);
    }

    if (privateKeyPem) {
      await IdentityVault.put({ enrollmentId, mspId, certificatePem: certificatePEM, privateKeyPem });
    }

    try {
      await DBService.createUser({
        enrollment_id: enrollmentId,
        msp_id: mspId,
        role,
        public_key: publicKeyPEM,
        signing_public_key: signingPublicKeyPEM,
        is_verified: isVerified,
        full_name: fullName || enrollmentId
      });
    } catch (err) {
      if (privateKeyPem) await IdentityVault.delete(enrollmentId).catch(() => undefined);
      throw err;
    }

    return { enrollmentId, mspId, role, isVerified, certificate: certificatePEM, publicKey: publicKeyPEM, publicKeyPEM };
  }

  /**
   * Admin approval of a doctor. Chaincode trusts the `verified` attribute in the doctor's certificate,
   * and certificate attributes are immutable, so verification means: update the CA identity's attributes,
   * re-enroll to obtain a NEW certificate carrying verified=true, and swap it into the vault.
   * (The previous certificate stays valid until it expires but carries verified=false, i.e. less privilege.)
   */
  public static async verifyDoctor(doctorEnrollmentId: string): Promise<UserRow | null> {
    const user = await DBService.getUserByEnrollmentId(doctorEnrollmentId);
    if (!user) throw new HttpError(404, `User '${doctorEnrollmentId}' not found.`);
    if (user.role !== 'doctor') throw new HttpError(400, `User '${doctorEnrollmentId}' is not a doctor.`);

    if (await IdentityVault.has(doctorEnrollmentId)) {
      const mspId = user.msp_id;
      try {
        const ca = this.getCA(mspId);
        const registrar = await this.getRegistrar(mspId);
        const current = await IdentityVault.get(doctorEnrollmentId);

        await (ca.newIdentityService() as any).update(doctorEnrollmentId, { attrs: attrsFor('doctor', true) }, registrar);

        const currentUser = User.createUser(doctorEnrollmentId, '', mspId, current.certificatePem, current.privateKeyPem);
        const renewed = await ca.reenroll(currentUser, ATTR_REQS);
        await IdentityVault.put({ enrollmentId: doctorEnrollmentId, mspId, certificatePem: renewed.certificate, privateKeyPem: renewed.key.toBytes() });

        // Drop any cached gateway connections still signing with the old certificate.
        const { GatewayProvider } = await import('./gatewayProvider');
        GatewayProvider.invalidate(doctorEnrollmentId);
      } catch (err) {
        throw new ServiceUnavailableError(`Could not re-issue certificate for '${doctorEnrollmentId}': ${(err as Error).message}`);
      }
    } else if (!config.allowMocks) {
      throw new ServiceUnavailableError(`No Fabric identity is stored for '${doctorEnrollmentId}'; cannot issue a verified certificate.`);
    }

    return await DBService.setUserVerified(doctorEnrollmentId, true);
  }
}
