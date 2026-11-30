export interface RecordAddedEvent {
  recordId: string;
  patientEnrollmentId: string;
  creatorEnrollmentId: string;
  ipfsCid: string;
  fileHash: string;
  recordType: string;
  timestamp: string;
}

export interface AccessGrantedEvent {
  recordId: string;
  patientEnrollmentId: string;
  doctorEnrollmentId: string;
  expiresAt: string;
  timestamp: string;
}

export interface AccessRevokedEvent {
  recordId: string;
  patientEnrollmentId: string;
  doctorEnrollmentId: string;
  timestamp: string;
}

export interface RecordViewedEvent {
  recordId: string;
  viewerEnrollmentId: string;
  viewerMSP: string;
  viewerRole: string;
  timestamp: string;
}
