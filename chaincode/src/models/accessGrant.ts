import { Object, Property } from 'fabric-contract-api';

@Object()
export class AccessGrant {
  @Property()
  public docType: string = 'accessGrant';

  @Property()
  public recordId: string = '';

  @Property()
  public granteeEnrollmentId: string = ''; // Doctor or authorized entity

  @Property()
  public grantedBy: string = ''; // Patient enrollment ID

  @Property()
  public grantedAt: string = '';

  @Property()
  public expiresAt: string = ''; // ISO string timestamp or '0' for permanent

  @Property()
  public isActive: boolean = true;
}
