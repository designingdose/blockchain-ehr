import { Object, Property } from 'fabric-contract-api';

@Object()
export class MedicalRecord {
  @Property()
  public docType: string = 'medicalRecord';

  @Property()
  public recordId: string = '';

  @Property()
  public patientEnrollmentId: string = '';

  @Property()
  public creatorEnrollmentId: string = '';

  @Property()
  public creatorMSP: string = '';

  @Property()
  public ipfsCid: string = '';

  @Property()
  public fileHash: string = ''; // SHA-256 of the decrypted payload

  @Property()
  public recordType: string = ''; // e.g., LAB_REPORT, PRESCRIPTION, SCAN, DIAGNOSIS

  @Property()
  public createdAt: string = '';

  @Property()
  public updatedAt: string = '';
}
