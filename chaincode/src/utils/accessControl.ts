import { Context } from 'fabric-contract-api';

export interface ClientIdentityDetails {
  id: string;
  mspId: string;
  role: string | null;
  isVerified: boolean;
  enrollmentId: string;
}

export class AccessControlUtil {
  public static getClientDetails(ctx: Context): ClientIdentityDetails {
    const clientIdentity = ctx.clientIdentity;
    const mspId = clientIdentity.getMSPID();
    const id = clientIdentity.getID();

    // Fabric CA custom attributes
    const roleAttr = clientIdentity.getAttributeValue('role');
    const verifiedAttr = clientIdentity.getAttributeValue('verified');
    const enrollmentIdAttr = clientIdentity.getAttributeValue('hf.EnrollmentID');

    // Fallback: extract enrollmentId from X.509 Subject if hf.EnrollmentID is null
    let enrollmentId = enrollmentIdAttr || '';
    if (!enrollmentId) {
      // clientIdentity.getID() looks like: x509::CN=doctor1,O=HospitalOrg...::CN=ca-hospital...
      const match = id.match(/CN=([^,:]+)/);
      enrollmentId = match ? match[1] : id;
    }

    return {
      id,
      mspId,
      role: roleAttr ? roleAttr.toLowerCase() : null,
      isVerified: verifiedAttr === 'true' || verifiedAttr === '1',
      enrollmentId
    };
  }

  public static assertRole(ctx: Context, allowedRoles: string[]): ClientIdentityDetails {
    const details = this.getClientDetails(ctx);
    if (!details.role || !allowedRoles.includes(details.role)) {
      throw new Error(`Access Denied: Caller with role '${details.role || 'none'}' does not possess required role(s): [${allowedRoles.join(', ')}]`);
    }
    return details;
  }

  public static assertVerified(details: ClientIdentityDetails): void {
    if (!details.isVerified) {
      throw new Error(`Access Denied: Identity '${details.enrollmentId}' is not verified by organization authority.`);
    }
  }
}
