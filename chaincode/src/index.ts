import { EHRContract } from './contracts/ehrContract';

export { EHRContract } from './contracts/ehrContract';
export { MedicalRecord } from './models/medicalRecord';
export { AccessGrant } from './models/accessGrant';
export {
  RecordAddedEvent,
  AccessGrantedEvent,
  AccessRevokedEvent,
  RecordViewedEvent
} from './models/auditEvent';

export const contracts: any[] = [EHRContract];
