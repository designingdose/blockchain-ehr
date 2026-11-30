import { Request, Response, NextFunction } from 'express';
import { IPFSService } from '../services/ipfsService';
import { ContractService } from '../services/contractService';
import { EventListenerService } from '../services/eventListener';
import { DBService } from '../database/db';
import { v4 as uuidv4 } from 'uuid';
import { HttpError } from '../errors';
import { isAccessKeyActive, loadOwnedRecord } from '../security/authorization';

const ID_PATTERN = /^[A-Za-z0-9_.:@-]{1,128}$/;

/** '0'/empty means permanent; otherwise an ISO date in the future. */
function parseExpiry(expiresAt: unknown): string {
  if (expiresAt === undefined || expiresAt === null || expiresAt === '' || expiresAt === '0') return '0';
  const ms = typeof expiresAt === 'string' ? Date.parse(expiresAt) : NaN;
  if (isNaN(ms) || ms <= Date.now()) throw new HttpError(400, "expiresAt must be '0' (permanent) or a future ISO-8601 date.");
  return new Date(ms).toISOString();
}

export class RecordController {
  public static async upload(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const auth = req.auth!;
      const {
        recordType,
        title,
        description,
        fileHash,
        encryptedFileBase64,
        encryptedSymmetricKey,
        iv,
        authTag,
        mimeType
      } = req.body;

      // Who is the record for? Patients upload only for themselves; verified doctors for an enrolled patient.
      let patientEnrollmentId: string;
      if (auth.role === 'patient') {
        patientEnrollmentId = auth.enrollmentId;
        if (req.body.patientEnrollmentId && req.body.patientEnrollmentId !== auth.enrollmentId) {
          throw new HttpError(403, 'Patients can only upload records for themselves.');
        }
      } else if (auth.role === 'doctor') {
        if (!auth.isVerified) throw new HttpError(403, 'Your identity has not been verified yet.');
        patientEnrollmentId = req.body.patientEnrollmentId;
        const patient = patientEnrollmentId ? await DBService.getUserByEnrollmentId(patientEnrollmentId) : null;
        if (!patient || patient.role !== 'patient') {
          throw new HttpError(400, 'patientEnrollmentId must be an enrolled patient.');
        }
      } else {
        throw new HttpError(403, 'Only patients and verified doctors can upload records.');
      }

      if (!fileHash || !encryptedFileBase64 || !encryptedSymmetricKey || !iv || !authTag) {
        res.status(400).json({
          error: 'Missing required fields: fileHash, encryptedFileBase64, encryptedSymmetricKey, iv, authTag.'
        });
        return;
      }

      const recordId = req.body.recordId || `rec_${uuidv4().substring(0, 8)}`;
      if (typeof recordId !== 'string' || !ID_PATTERN.test(recordId)) {
        throw new HttpError(400, 'recordId must be 1-128 characters of letters, digits, and _ . : @ -');
      }
      const fileBuffer = Buffer.from(encryptedFileBase64, 'base64');

      // 1. Upload encrypted file to IPFS
      const ipfsResult = await IPFSService.uploadEncryptedFile(fileBuffer);

      // 2. Transact on Hyperledger Fabric ledger (signed as the authenticated caller)
      const ledgerRecord = await ContractService.registerRecord({
        recordId,
        patientEnrollmentId,
        ipfsCid: ipfsResult.cid,
        fileHash,
        recordType: recordType || 'LAB_REPORT',
        callerEnrollmentId: auth.enrollmentId,
        callerMSP: auth.mspId
      });

      // 3. Store off-chain searchable metadata in PostgreSQL
      const dbRecord = await DBService.createRecord({
        record_id: recordId,
        patient_enrollment_id: patientEnrollmentId,
        creator_enrollment_id: auth.enrollmentId,
        record_type: recordType || 'LAB_REPORT',
        title: title || 'Untitled Record',
        description: description || '',
        ipfs_cid: ipfsResult.cid,
        file_hash: fileHash,
        file_size_bytes: fileBuffer.length,
        mime_type: mimeType || 'application/octet-stream'
      });

      // 4. Store initial access key for owner
      await DBService.saveAccessKey({
        record_id: recordId,
        grantee_enrollment_id: patientEnrollmentId,
        encrypted_symmetric_key: encryptedSymmetricKey,
        iv,
        auth_tag: authTag,
        status: 'ACTIVE'
      });

      // 5. Ingest event into audit log
      await EventListenerService.processEvent({
        eventName: 'RecordAdded',
        txId: `tx_${Date.now()}`,
        payload: {
          recordId,
          patientEnrollmentId,
          creatorEnrollmentId: auth.enrollmentId,
          creatorMSP: auth.mspId,
          ipfsCid: ipfsResult.cid,
          fileHash,
          recordType,
          timestamp: new Date().toISOString()
        }
      });

      res.status(201).json({
        message: 'Medical record encrypted, pinned to IPFS, and registered on ledger.',
        data: {
          recordId,
          ipfsCid: ipfsResult.cid,
          fileHash,
          metadata: dbRecord,
          ledger: ledgerRecord
        }
      });
    } catch (err: any) {
      Next(err);
    }
  }

  public static async grantAccess(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const { id } = req.params;
      const auth = req.auth!;
      const { doctorEnrollmentId, encryptedSymmetricKey, iv, authTag } = req.body;

      if (!doctorEnrollmentId || !encryptedSymmetricKey || !iv || !authTag) {
        res.status(400).json({ error: 'doctorEnrollmentId, encryptedSymmetricKey, iv, authTag are required.' });
        return;
      }

      await loadOwnedRecord(auth, id); // only the owning patient may share a record
      const expiresAt = parseExpiry(req.body.expiresAt);

      const doctor = await DBService.getUserByEnrollmentId(doctorEnrollmentId);
      if (!doctor || doctor.role !== 'doctor') {
        throw new HttpError(400, 'doctorEnrollmentId must be an enrolled doctor.');
      }

      // 1. Submit GrantAccess to Fabric Chaincode (signed as the patient)
      const grant = await ContractService.grantAccess({
        recordId: id,
        doctorEnrollmentId,
        expiresAt,
        callerEnrollmentId: auth.enrollmentId
      });

      // 2. Save wrapped AES key for doctor in PostgreSQL
      const dbKey = await DBService.saveAccessKey({
        record_id: id,
        grantee_enrollment_id: doctorEnrollmentId,
        encrypted_symmetric_key: encryptedSymmetricKey,
        iv,
        auth_tag: authTag,
        status: 'ACTIVE',
        expires_at: expiresAt !== '0' ? new Date(expiresAt) : undefined
      });

      // 3. Emit / log event
      await EventListenerService.processEvent({
        eventName: 'AccessGranted',
        txId: `tx_grant_${Date.now()}`,
        payload: {
          recordId: id,
          doctorEnrollmentId,
          expiresAt,
          timestamp: new Date().toISOString()
        }
      });

      res.status(200).json({
        message: `Access granted to doctor '${doctorEnrollmentId}'.`,
        data: { grant, accessKey: dbKey }
      });
    } catch (err: any) {
      Next(err);
    }
  }

  public static async revokeAccess(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const { id } = req.params;
      const auth = req.auth!;
      const { doctorEnrollmentId } = req.body;

      if (!doctorEnrollmentId) {
        res.status(400).json({ error: 'doctorEnrollmentId is required.' });
        return;
      }

      await loadOwnedRecord(auth, id);

      // 1. Submit RevokeAccess to Fabric Chaincode (signed as the patient)
      await ContractService.revokeAccess({
        recordId: id,
        doctorEnrollmentId,
        callerEnrollmentId: auth.enrollmentId
      });

      // 2. Update status in Postgres
      const existing = await DBService.getAccessKey(id, doctorEnrollmentId);
      if (existing) {
        existing.status = 'REVOKED';
        await DBService.saveAccessKey(existing);
      }

      // 3. Log event
      await EventListenerService.processEvent({
        eventName: 'AccessRevoked',
        txId: `tx_rev_${Date.now()}`,
        payload: {
          recordId: id,
          doctorEnrollmentId,
          timestamp: new Date().toISOString()
        }
      });

      res.status(200).json({
        message: `Access revoked for doctor '${doctorEnrollmentId}'.`
      });
    } catch (err: any) {
      Next(err);
    }
  }

  public static async getForReading(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const { id } = req.params;
      const auth = req.auth!;
      const callerEnrollmentId = auth.enrollmentId;
      const callerRole = auth.role;

      // 1. Verify access & log read on ledger (emits RecordViewed)
      const ledgerVerification = await ContractService.verifyAndLogRead({
        recordId: id,
        callerEnrollmentId,
        callerRole
      });

      // 2. Fetch off-chain record metadata
      const record = await DBService.getRecord(id);
      if (!record) {
        res.status(404).json({ error: `Record '${id}' metadata not found.` });
        return;
      }

      // 3. Fetch wrapped AES key for caller
      const accessKey = await DBService.getAccessKey(id, callerEnrollmentId);
      if (!isAccessKeyActive(accessKey)) {
        res.status(403).json({ error: 'Access key not found, revoked, or expired for this identity.' });
        return;
      }

      // 4. Fetch encrypted ciphertext from IPFS
      const encryptedFileBuffer = await IPFSService.getEncryptedFile(record.ipfs_cid);

      // 5. Ingest view event
      await EventListenerService.processEvent({
        eventName: 'RecordViewed',
        txId: `tx_read_${Date.now()}`,
        payload: {
          recordId: id,
          viewerEnrollmentId: callerEnrollmentId,
          viewerRole: callerRole,
          timestamp: new Date().toISOString()
        }
      });

      res.status(200).json({
        data: {
          recordId: id,
          title: record.title,
          recordType: record.record_type,
          mimeType: record.mime_type,
          encryptedFileBase64: encryptedFileBuffer.toString('base64'),
          encryptedSymmetricKey: accessKey.encrypted_symmetric_key,
          iv: accessKey.iv,
          authTag: accessKey.auth_tag,
          ledgerVerification
        }
      });
    } catch (err: any) {
      Next(err);
    }
  }

  public static async listPatientRecords(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const auth = req.auth!;
      const { patientId } = req.params;

      let records;
      if (auth.role === 'patient') {
        if (patientId !== auth.enrollmentId) throw new HttpError(403, 'You can only list your own records.');
        records = await DBService.listPatientRecords(patientId);
      } else if (auth.role === 'doctor') {
        if (!auth.isVerified) throw new HttpError(403, 'Your identity has not been verified yet.');
        // Doctors only ever see what a patient has shared with them (active, unexpired grants).
        records = await DBService.listRecordsGrantedTo(auth.enrollmentId, patientId);
      } else if (auth.role === 'admin' && auth.isVerified) {
        records = await DBService.listPatientRecords(patientId);
      } else {
        throw new HttpError(403, 'You are not permitted to list these records.');
      }

      res.status(200).json({ data: records });
    } catch (err: any) {
      Next(err);
    }
  }
}
