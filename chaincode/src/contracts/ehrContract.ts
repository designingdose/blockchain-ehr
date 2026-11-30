import { Context, Contract, Info, Returns, Transaction } from 'fabric-contract-api';
import { MedicalRecord } from '../models/medicalRecord';
import { AccessGrant } from '../models/accessGrant';
import {
  RecordAddedEvent,
  AccessGrantedEvent,
  AccessRevokedEvent,
  RecordViewedEvent
} from '../models/auditEvent';
import { AccessControlUtil, ClientIdentityDetails } from '../utils/accessControl';

type GrantStatus = 'none' | 'active' | 'revoked' | 'expired';

// IDs become ledger keys / composite-key components, so keep them to a safe alphabet.
// This also rules out U+0000, which Fabric reserves for composite keys.
const ID_PATTERN = /^[A-Za-z0-9_.:@-]{1,128}$/;
const GRANT_OBJECT_TYPE = 'grant';

@Info({ title: 'EHRContract', description: 'Enterprise Electronic Health Record Smart Contract' })
export class EHRContract extends Contract {
  private static readonly PDC_NAME = 'ehrAccessPDC';

  constructor() {
    super('EHRContract');
  }

  // ---------------------------------------------------------------------------
  // Time helpers (deterministic: always derived from the transaction timestamp)
  // ---------------------------------------------------------------------------

  private toSeconds(raw: any): number {
    if (raw === undefined || raw === null) return 0;
    if (typeof raw === 'number') return raw;
    if (typeof raw.toNumber === 'function') return raw.toNumber(); // protobuf Long
    if (typeof raw.low === 'number') return raw.low;
    return Number(raw);
  }

  private getCurrentTimestampMs(ctx: Context): number {
    const txTime = ctx.stub.getTxTimestamp();
    const sec = txTime ? this.toSeconds(txTime.seconds) : 0;
    if (!isNaN(sec) && sec > 0) {
      return sec * 1000;
    }
    throw new Error('Unable to read a valid transaction timestamp.');
  }

  private getTimestampISO(ctx: Context): string {
    return new Date(this.getCurrentTimestampMs(ctx)).toISOString();
  }

  // ---------------------------------------------------------------------------
  // Validation helpers
  // ---------------------------------------------------------------------------

  private assertValidId(name: string, value: string): void {
    if (!value || !ID_PATTERN.test(value)) {
      throw new Error(`Invalid ${name}: must match ${ID_PATTERN} (1-128 chars).`);
    }
  }

  /** '0' means permanent; otherwise must be an ISO timestamp strictly after the tx time. */
  private normalizeExpiry(ctx: Context, expiresAt: string | undefined): string {
    if (!expiresAt || expiresAt === '0') return '0';
    const expiryMs = Date.parse(expiresAt);
    if (isNaN(expiryMs)) {
      throw new Error(`Invalid expiresAt '${expiresAt}': must be '0' (permanent) or an ISO-8601 timestamp.`);
    }
    if (expiryMs <= this.getCurrentTimestampMs(ctx)) {
      throw new Error(`Invalid expiresAt '${expiresAt}': must be in the future.`);
    }
    return new Date(expiryMs).toISOString();
  }

  // ---------------------------------------------------------------------------
  // Grant storage helpers (composite keys: no collision with record IDs)
  // ---------------------------------------------------------------------------

  private getGrantKey(ctx: Context, recordId: string, granteeEnrollmentId: string): string {
    return ctx.stub.createCompositeKey(GRANT_OBJECT_TYPE, [recordId, granteeEnrollmentId]);
  }

  private async loadGrant(ctx: Context, recordId: string, granteeEnrollmentId: string): Promise<AccessGrant | null> {
    const grantKey = this.getGrantKey(ctx, recordId, granteeEnrollmentId);
    let grantBytes = await ctx.stub.getState(grantKey);

    if (!grantBytes || grantBytes.length === 0) {
      try {
        grantBytes = await ctx.stub.getPrivateData(EHRContract.PDC_NAME, grantKey);
      } catch {
        // PDC not available in this environment
      }
    }

    if (!grantBytes || grantBytes.length === 0) return null;
    const grant: AccessGrant = JSON.parse(grantBytes.toString());
    // Defensive: a stored object that is not a grant for this exact pair is never honoured.
    if (grant.docType !== 'accessGrant' || grant.recordId !== recordId || grant.granteeEnrollmentId !== granteeEnrollmentId) {
      return null;
    }
    return grant;
  }

  private async saveGrant(ctx: Context, grant: AccessGrant): Promise<void> {
    const grantKey = this.getGrantKey(ctx, grant.recordId, grant.granteeEnrollmentId);
    const grantBytes = Buffer.from(JSON.stringify(grant));

    // Try storing in PDC first; dual-write to state for queries
    try {
      await ctx.stub.putPrivateData(EHRContract.PDC_NAME, grantKey, grantBytes);
    } catch {
      // Graceful fallback when running in environments without PDC
    }
    await ctx.stub.putState(grantKey, grantBytes);
  }

  private evaluateGrant(ctx: Context, grant: AccessGrant | null): GrantStatus {
    if (!grant) return 'none';
    if (!grant.isActive) return 'revoked';
    if (grant.expiresAt && grant.expiresAt !== '0') {
      const expirationMs = Date.parse(grant.expiresAt);
      // An unparseable expiry must fail closed, never behave as "permanent".
      if (isNaN(expirationMs) || this.getCurrentTimestampMs(ctx) > expirationMs) {
        return 'expired';
      }
    }
    return 'active';
  }

  /** Throws unless the caller may see this record's metadata (owner, active grantee, or verified admin). */
  private async assertCanViewRecord(ctx: Context, caller: ClientIdentityDetails, record: MedicalRecord): Promise<void> {
    if (record.patientEnrollmentId === caller.enrollmentId && caller.role === 'patient') return;
    if (caller.role === 'admin' && caller.isVerified) return;

    if (caller.role === 'doctor' && caller.isVerified) {
      const status = this.evaluateGrant(ctx, await this.loadGrant(ctx, record.recordId, caller.enrollmentId));
      if (status === 'active') return;
    }
    throw new Error(`Access Denied: Caller '${caller.enrollmentId}' is not permitted to view record '${record.recordId}'.`);
  }

  @Transaction(false)
  public async InitLedger(ctx: Context): Promise<void> {
    console.info('EHRContract initialized successfully');
  }

  /**
   * Register a new encrypted medical record on ledger.
   * Callable only by a verified doctor or the patient themselves.
   */
  @Transaction()
  @Returns('string')
  public async RegisterRecord(
    ctx: Context,
    recordId: string,
    patientEnrollmentId: string,
    ipfsCid: string,
    fileHash: string,
    recordType: string
  ): Promise<string> {
    if (!recordId || !patientEnrollmentId || !ipfsCid || !fileHash || !recordType) {
      throw new Error('All parameters (recordId, patientEnrollmentId, ipfsCid, fileHash, recordType) are required.');
    }
    this.assertValidId('recordId', recordId);
    this.assertValidId('patientEnrollmentId', patientEnrollmentId);

    const caller: ClientIdentityDetails = AccessControlUtil.getClientDetails(ctx);

    // ABAC Invariant Check
    const isOwnerPatient = caller.role === 'patient' && caller.enrollmentId === patientEnrollmentId;
    const isVerifiedDoctor = caller.role === 'doctor' && caller.isVerified;

    if (!isOwnerPatient && !isVerifiedDoctor) {
      throw new Error(
        `Access Denied: Only the patient owner ('${patientEnrollmentId}') or a verified doctor can register records. Caller was '${caller.enrollmentId}' with role '${caller.role}', verified=${caller.isVerified}`
      );
    }

    // Ensure record does not already exist
    const existingBytes = await ctx.stub.getState(recordId);
    if (existingBytes && existingBytes.length > 0) {
      throw new Error(`Record with ID '${recordId}' already exists.`);
    }

    const timestamp = this.getTimestampISO(ctx);

    const record: MedicalRecord = {
      docType: 'medicalRecord',
      recordId,
      patientEnrollmentId,
      creatorEnrollmentId: caller.enrollmentId,
      creatorMSP: caller.mspId,
      ipfsCid,
      fileHash,
      recordType: recordType.toUpperCase(),
      createdAt: timestamp,
      updatedAt: timestamp
    };

    await ctx.stub.putState(recordId, Buffer.from(JSON.stringify(record)));

    // Emit RecordAdded event
    const eventPayload: RecordAddedEvent = {
      recordId,
      patientEnrollmentId,
      creatorEnrollmentId: caller.enrollmentId,
      ipfsCid,
      fileHash,
      recordType: record.recordType,
      timestamp
    };
    ctx.stub.setEvent('RecordAdded', Buffer.from(JSON.stringify(eventPayload)));

    return JSON.stringify(record);
  }

  /**
   * Grant access to a doctor for a medical record.
   * Only callable by the owning patient.
   */
  @Transaction()
  @Returns('string')
  public async GrantAccess(
    ctx: Context,
    recordId: string,
    doctorEnrollmentId: string,
    expiresAt: string = '0'
  ): Promise<string> {
    if (!recordId || !doctorEnrollmentId) {
      throw new Error('recordId and doctorEnrollmentId are required.');
    }
    this.assertValidId('recordId', recordId);
    this.assertValidId('doctorEnrollmentId', doctorEnrollmentId);

    const caller = AccessControlUtil.getClientDetails(ctx);
    const record = await this.getRecordInternal(ctx, recordId);

    // Only the patient who owns the record can grant access
    if (caller.role !== 'patient' || record.patientEnrollmentId !== caller.enrollmentId) {
      throw new Error(`Access Denied: Only the record owner '${record.patientEnrollmentId}' can grant access. Caller was '${caller.enrollmentId}'`);
    }

    const normalizedExpiry = this.normalizeExpiry(ctx, expiresAt);
    const timestamp = this.getTimestampISO(ctx);

    const grant: AccessGrant = {
      docType: 'accessGrant',
      recordId,
      granteeEnrollmentId: doctorEnrollmentId,
      grantedBy: caller.enrollmentId,
      grantedAt: timestamp,
      expiresAt: normalizedExpiry,
      isActive: true
    };

    await this.saveGrant(ctx, grant);

    // Emit AccessGranted event
    const eventPayload: AccessGrantedEvent = {
      recordId,
      patientEnrollmentId: record.patientEnrollmentId,
      doctorEnrollmentId,
      expiresAt: grant.expiresAt,
      timestamp
    };
    ctx.stub.setEvent('AccessGranted', Buffer.from(JSON.stringify(eventPayload)));

    return JSON.stringify(grant);
  }

  /**
   * Revoke access for a doctor from a record.
   * Only callable by the owning patient.
   */
  @Transaction()
  @Returns('string')
  public async RevokeAccess(ctx: Context, recordId: string, doctorEnrollmentId: string): Promise<string> {
    if (!recordId || !doctorEnrollmentId) {
      throw new Error('recordId and doctorEnrollmentId are required.');
    }
    this.assertValidId('recordId', recordId);
    this.assertValidId('doctorEnrollmentId', doctorEnrollmentId);

    const caller = AccessControlUtil.getClientDetails(ctx);
    const record = await this.getRecordInternal(ctx, recordId);

    if (caller.role !== 'patient' || record.patientEnrollmentId !== caller.enrollmentId) {
      throw new Error(`Access Denied: Only the record owner '${record.patientEnrollmentId}' can revoke access. Caller was '${caller.enrollmentId}'`);
    }

    const grant = await this.loadGrant(ctx, recordId, doctorEnrollmentId);
    if (!grant) {
      throw new Error(`Grant not found for record '${recordId}' and doctor '${doctorEnrollmentId}'`);
    }

    grant.isActive = false;
    await this.saveGrant(ctx, grant);

    const eventPayload: AccessRevokedEvent = {
      recordId,
      patientEnrollmentId: record.patientEnrollmentId,
      doctorEnrollmentId,
      timestamp: this.getTimestampISO(ctx)
    };
    ctx.stub.setEvent('AccessRevoked', Buffer.from(JSON.stringify(eventPayload)));

    return JSON.stringify(grant);
  }

  /**
   * Verifies access permission and logs a read access event on the ledger.
   * Returns { ipfsCid, fileHash, recordType } upon successful verification.
   */
  @Transaction()
  @Returns('string')
  public async VerifyAndLogRead(ctx: Context, recordId: string): Promise<string> {
    const caller = AccessControlUtil.getClientDetails(ctx);
    const record = await this.getRecordInternal(ctx, recordId);

    const isOwner = caller.role === 'patient' && record.patientEnrollmentId === caller.enrollmentId;

    if (!isOwner) {
      // Non-owners must be verified doctors holding an active, unexpired grant
      if (caller.role !== 'doctor' || !caller.isVerified) {
        throw new Error(`Access Denied: Caller '${caller.enrollmentId}' does not have permission to view record '${recordId}' (a verified doctor with an active grant is required).`);
      }

      const status = this.evaluateGrant(ctx, await this.loadGrant(ctx, recordId, caller.enrollmentId));
      if (status === 'none') {
        throw new Error(`Access Denied: Caller '${caller.enrollmentId}' does not have permission to view record '${recordId}'`);
      }
      if (status === 'revoked') {
        throw new Error(`Access Denied: Access grant for caller '${caller.enrollmentId}' on record '${recordId}' has been revoked.`);
      }
      if (status === 'expired') {
        throw new Error(`Access Denied: Access grant for caller '${caller.enrollmentId}' on record '${recordId}' has expired.`);
      }
    }

    const timestamp = this.getTimestampISO(ctx);

    // Emit RecordViewed chaincode event
    const eventPayload: RecordViewedEvent = {
      recordId,
      viewerEnrollmentId: caller.enrollmentId,
      viewerMSP: caller.mspId,
      viewerRole: caller.role || 'unknown',
      timestamp
    };
    ctx.stub.setEvent('RecordViewed', Buffer.from(JSON.stringify(eventPayload)));

    const result = {
      recordId: record.recordId,
      ipfsCid: record.ipfsCid,
      fileHash: record.fileHash,
      recordType: record.recordType,
      patientEnrollmentId: record.patientEnrollmentId,
      createdAt: record.createdAt
    };

    return JSON.stringify(result);
  }

  /**
   * Rich CouchDB query for a patient's medical records.
   *  - patient: own records only
   *  - verified admin: all records of the patient
   *  - verified doctor: only records the doctor currently holds an active grant for
   *  - anyone else (including identities with no role): denied
   */
  @Transaction(false)
  @Returns('string')
  public async QueryPatientRecords(ctx: Context, patientEnrollmentId: string): Promise<string> {
    if (!patientEnrollmentId) {
      throw new Error('patientEnrollmentId is required.');
    }

    const caller = AccessControlUtil.getClientDetails(ctx);
    const isOwner = caller.role === 'patient' && caller.enrollmentId === patientEnrollmentId;
    const isAdmin = caller.role === 'admin' && caller.isVerified;
    const isDoctor = caller.role === 'doctor' && caller.isVerified;

    if (!isOwner && !isAdmin && !isDoctor) {
      throw new Error(`Access Denied: Caller '${caller.enrollmentId}' (role '${caller.role || 'none'}') may not query records of '${patientEnrollmentId}'.`);
    }

    const queryString = JSON.stringify({
      selector: {
        docType: 'medicalRecord',
        patientEnrollmentId
      }
    });

    const iterator = await ctx.stub.getQueryResult(queryString);
    const records: MedicalRecord[] = [];

    while (true) {
      const res = await iterator.next();
      if (res.value && res.value.value) {
        try {
          const valStr = Buffer.from(res.value.value).toString('utf8');
          if (valStr) {
            records.push(JSON.parse(valStr));
          }
        } catch {
          // ignore corrupted entry
        }
      }
      if (res.done) {
        await iterator.close();
        break;
      }
    }

    if (isDoctor && !isOwner && !isAdmin) {
      const visible: MedicalRecord[] = [];
      for (const rec of records) {
        const status = this.evaluateGrant(ctx, await this.loadGrant(ctx, rec.recordId, caller.enrollmentId));
        if (status === 'active') visible.push(rec);
      }
      return JSON.stringify(visible);
    }

    return JSON.stringify(records);
  }

  /**
   * Retrieves the full tamper-proof audit trail for a record key.
   * Restricted to the owner, a doctor with an active grant, or a verified admin.
   */
  @Transaction(false)
  @Returns('string')
  public async GetRecordHistory(ctx: Context, recordId: string): Promise<string> {
    if (!recordId) {
      throw new Error('recordId is required.');
    }

    const caller = AccessControlUtil.getClientDetails(ctx);
    const record = await this.getRecordInternal(ctx, recordId);
    await this.assertCanViewRecord(ctx, caller, record);

    const iterator = await ctx.stub.getHistoryForKey(recordId);
    const history: Array<{ txId: string; timestamp: string; isDelete: boolean; value: any }> = [];

    while (true) {
      const res = await iterator.next();
      if (res.value) {
        let parsedValue: any = null;
        if (res.value.value && res.value.value.length > 0) {
          const valStr = Buffer.from(res.value.value).toString('utf8');
          try {
            parsedValue = JSON.parse(valStr);
          } catch {
            parsedValue = valStr;
          }
        }

        const sec = res.value.timestamp ? this.toSeconds(res.value.timestamp.seconds) : 0;

        history.push({
          txId: res.value.txId,
          // History entries carry the original commit time; never substitute "now" (non-deterministic).
          timestamp: sec > 0 ? new Date(sec * 1000).toISOString() : '',
          isDelete: res.value.isDelete,
          value: parsedValue
        });
      }
      if (res.done) {
        await iterator.close();
        break;
      }
    }

    return JSON.stringify(history);
  }

  // --- Internal Helper Methods ---

  private async getRecordInternal(ctx: Context, recordId: string): Promise<MedicalRecord> {
    const recordBytes = await ctx.stub.getState(recordId);
    if (!recordBytes || recordBytes.length === 0) {
      throw new Error(`Medical record with ID '${recordId}' does not exist on ledger.`);
    }
    const record: MedicalRecord = JSON.parse(recordBytes.toString());
    if (record.docType !== 'medicalRecord') {
      throw new Error(`Medical record with ID '${recordId}' does not exist on ledger.`);
    }
    return record;
  }
}
