export type UserRole = 'patient' | 'doctor' | 'admin';

export interface UserProfile {
  enrollmentId: string;
  mspId: string;
  role: UserRole;
  publicKeyPEM: string;
  isVerified: boolean;
  fullName?: string;
}

export interface MedicalRecordItem {
  id: string;
  record_id: string;
  patient_enrollment_id: string;
  creator_enrollment_id: string;
  record_type: string;
  title: string;
  description?: string;
  ipfs_cid: string;
  file_hash: string;
  file_size_bytes?: number;
  mime_type?: string;
  created_at: string;
}

export interface LedgerHistoryEntry {
  txId: string;
  timestamp: string;
  isDelete: boolean;
  value: any;
}

export interface AuditLogEntry {
  id: string;
  tx_id: string;
  record_id: string;
  event_type: 'RecordAdded' | 'AccessGranted' | 'AccessRevoked' | 'RecordViewed';
  actor_enrollment_id: string;
  actor_msp_id: string;
  timestamp: string;
  details?: any;
}

export interface SignedInSession {
  token: string;
  expiresAt: string;
  user: UserProfile;
}
