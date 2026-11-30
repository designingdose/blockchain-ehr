import { AuthContext } from '../services/authService';
import { AccessKeyRow, DBService, MedicalRecordRow } from '../database/db';
import { HttpError } from '../errors';

export function isAccessKeyActive(key: AccessKeyRow | null): key is AccessKeyRow {
  if (!key || key.status !== 'ACTIVE') return false;
  return !key.expires_at || new Date(key.expires_at).getTime() > Date.now();
}

/**
 * Who may see a record's metadata / audit trail: the owning patient, a verified admin (audit), or a verified
 * doctor holding an active grant. This mirrors the chaincode rules so the API refuses early; chaincode
 * remains the authority in live mode.
 */
export async function assertCanViewRecord(auth: AuthContext, record: MedicalRecordRow): Promise<void> {
  if (auth.role === 'patient' && record.patient_enrollment_id === auth.enrollmentId) return;
  if (auth.role === 'admin' && auth.isVerified) return;
  if (auth.role === 'doctor' && auth.isVerified) {
    if (isAccessKeyActive(await DBService.getAccessKey(record.record_id, auth.enrollmentId))) return;
  }
  throw new HttpError(403, `You are not permitted to access record '${record.record_id}'.`);
}

/** The record must exist and belong to the calling patient. */
export async function loadOwnedRecord(auth: AuthContext, recordId: string): Promise<MedicalRecordRow> {
  if (auth.role !== 'patient') throw new HttpError(403, 'Only the owning patient can do this.');
  const record = await DBService.getRecord(recordId);
  if (!record) throw new HttpError(404, `Record '${recordId}' not found.`);
  if (record.patient_enrollment_id !== auth.enrollmentId) {
    throw new HttpError(403, `You are not permitted to access record '${recordId}'.`);
  }
  return record;
}
