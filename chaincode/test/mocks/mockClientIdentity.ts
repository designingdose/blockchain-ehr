export class MockClientIdentity {
  public mspId: string;
  public id: string;
  public attributes: Map<string, string>;

  constructor(
    enrollmentId: string,
    role: string,
    mspId: string = 'HospitalOrgMSP',
    isVerified: boolean = true
  ) {
    this.mspId = mspId;
    this.id = `x509::CN=${enrollmentId},OU=client::CN=ca`;
    this.attributes = new Map<string, string>();
    this.attributes.set('role', role);
    this.attributes.set('verified', isVerified ? 'true' : 'false');
    this.attributes.set('hf.EnrollmentID', enrollmentId);
  }

  public getMSPID(): string {
    return this.mspId;
  }

  public getID(): string {
    return this.id;
  }

  public getAttributeValue(attrName: string): string | null {
    return this.attributes.get(attrName) || null;
  }
}
