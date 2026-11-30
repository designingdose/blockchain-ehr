import { EHRContract } from '../src/contracts/ehrContract';
import { MockClientIdentity } from './mocks/mockClientIdentity';
import { MockContext } from './mocks/mockContext';
import { AccessControlUtil } from '../src/utils/accessControl';

describe('EHRContract Unit Test Suite', () => {
  let contract: EHRContract;
  let patientIdentity: MockClientIdentity;
  let doctorIdentity: MockClientIdentity;
  let unverifiedDoctorIdentity: MockClientIdentity;
  let unauthorizedUserIdentity: MockClientIdentity;

  const RECORD_ID = 'rec_uuid_001';
  const PATIENT_ID = 'patient_alice';
  const DOCTOR_ID = 'doctor_bob';
  const IPFS_CID = 'QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco';
  const FILE_HASH = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const RECORD_TYPE = 'LAB_REPORT';

  beforeEach(() => {
    contract = new EHRContract();
    patientIdentity = new MockClientIdentity(PATIENT_ID, 'patient', 'PatientOrgMSP', true);
    doctorIdentity = new MockClientIdentity(DOCTOR_ID, 'doctor', 'HospitalOrgMSP', true);
    unverifiedDoctorIdentity = new MockClientIdentity('doctor_unverified', 'doctor', 'HospitalOrgMSP', false);
    unauthorizedUserIdentity = new MockClientIdentity('charlie', 'patient', 'PatientOrgMSP', true);
  });

  describe('InitLedger', () => {
    it('should initialize successfully', async () => {
      const ctx = new MockContext(patientIdentity);
      await expect(contract.InitLedger(ctx as any)).resolves.not.toThrow();
    });
  });

  describe('RegisterRecord (ABAC Enforcement)', () => {
    it('should allow patient owner to register own record and emit RecordAdded event', async () => {
      const ctx = new MockContext(patientIdentity);
      const resStr = await contract.RegisterRecord(
        ctx as any,
        RECORD_ID,
        PATIENT_ID,
        IPFS_CID,
        FILE_HASH,
        RECORD_TYPE
      );

      const res = JSON.parse(resStr);
      expect(res.recordId).toBe(RECORD_ID);
      expect(res.patientEnrollmentId).toBe(PATIENT_ID);
      expect(res.ipfsCid).toBe(IPFS_CID);
      expect(res.fileHash).toBe(FILE_HASH);

      // Verify event was emitted
      expect(ctx.stub.events.has('RecordAdded')).toBe(true);
      const event = JSON.parse(ctx.stub.events.get('RecordAdded')!.toString());
      expect(event.recordId).toBe(RECORD_ID);
      expect(event.patientEnrollmentId).toBe(PATIENT_ID);
    });

    it('should allow verified doctor to register record on behalf of patient', async () => {
      const ctx = new MockContext(doctorIdentity);
      const resStr = await contract.RegisterRecord(
        ctx as any,
        'rec_uuid_002',
        PATIENT_ID,
        IPFS_CID,
        FILE_HASH,
        'PRESCRIPTION'
      );

      const res = JSON.parse(resStr);
      expect(res.creatorEnrollmentId).toBe(DOCTOR_ID);
      expect(res.creatorMSP).toBe('HospitalOrgMSP');
    });

    it('should REJECT registration when doctor is unverified', async () => {
      const ctx = new MockContext(unverifiedDoctorIdentity);
      await expect(
        contract.RegisterRecord(
          ctx as any,
          'rec_fail_001',
          PATIENT_ID,
          IPFS_CID,
          FILE_HASH,
          RECORD_TYPE
        )
      ).rejects.toThrow(/Access Denied.*verified/i);
    });

    it('should REJECT registration when a patient tries to register for another patient', async () => {
      const ctx = new MockContext(unauthorizedUserIdentity); // charlie trying to register for alice
      await expect(
        contract.RegisterRecord(
          ctx as any,
          'rec_fail_002',
          PATIENT_ID,
          IPFS_CID,
          FILE_HASH,
          RECORD_TYPE
        )
      ).rejects.toThrow(/Access Denied/i);
    });

    it('should REJECT duplicate record registration', async () => {
      const ctx = new MockContext(patientIdentity);
      await contract.RegisterRecord(
        ctx as any,
        RECORD_ID,
        PATIENT_ID,
        IPFS_CID,
        FILE_HASH,
        RECORD_TYPE
      );

      await expect(
        contract.RegisterRecord(
          ctx as any,
          RECORD_ID,
          PATIENT_ID,
          IPFS_CID,
          FILE_HASH,
          RECORD_TYPE
        )
      ).rejects.toThrow(/already exists/i);
    });
  });

  describe('GrantAccess & RevokeAccess', () => {
    let ctx: MockContext;

    beforeEach(async () => {
      ctx = new MockContext(patientIdentity);
      await contract.RegisterRecord(
        ctx as any,
        RECORD_ID,
        PATIENT_ID,
        IPFS_CID,
        FILE_HASH,
        RECORD_TYPE
      );
    });

    it('should allow owning patient to grant access to a doctor', async () => {
      const expiresAt = new Date(Date.now() + 86400000).toISOString();
      const grantStr = await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, expiresAt);
      const grant = JSON.parse(grantStr);

      expect(grant.recordId).toBe(RECORD_ID);
      expect(grant.granteeEnrollmentId).toBe(DOCTOR_ID);
      expect(grant.isActive).toBe(true);

      expect(ctx.stub.events.has('AccessGranted')).toBe(true);
      const event = JSON.parse(ctx.stub.events.get('AccessGranted')!.toString());
      expect(event.doctorEnrollmentId).toBe(DOCTOR_ID);
    });

    it('should REJECT grant access if caller is NOT the owning patient', async () => {
      ctx.setClientIdentity(unauthorizedUserIdentity);
      await expect(
        contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0')
      ).rejects.toThrow(/Access Denied: Only the record owner/i);
    });

    it('should allow owning patient to revoke access and emit AccessRevoked', async () => {
      await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');

      const revokedStr = await contract.RevokeAccess(ctx as any, RECORD_ID, DOCTOR_ID);
      const revokedGrant = JSON.parse(revokedStr);
      expect(revokedGrant.isActive).toBe(false);

      expect(ctx.stub.events.has('AccessRevoked')).toBe(true);
      const event = JSON.parse(ctx.stub.events.get('AccessRevoked')!.toString());
      expect(event.doctorEnrollmentId).toBe(DOCTOR_ID);
    });

    it('should REJECT revoke access if caller is NOT the owning patient', async () => {
      await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');

      ctx.setClientIdentity(unauthorizedUserIdentity);
      await expect(
        contract.RevokeAccess(ctx as any, RECORD_ID, DOCTOR_ID)
      ).rejects.toThrow(/Access Denied/i);
    });
  });

  describe('VerifyAndLogRead (Access Verification & Audit Event)', () => {
    let ctx: MockContext;

    beforeEach(async () => {
      ctx = new MockContext(patientIdentity);
      await contract.RegisterRecord(
        ctx as any,
        RECORD_ID,
        PATIENT_ID,
        IPFS_CID,
        FILE_HASH,
        RECORD_TYPE
      );
    });

    it('should permit owning patient to read and emit RecordViewed event', async () => {
      const readStr = await contract.VerifyAndLogRead(ctx as any, RECORD_ID);
      const readResult = JSON.parse(readStr);

      expect(readResult.recordId).toBe(RECORD_ID);
      expect(readResult.ipfsCid).toBe(IPFS_CID);
      expect(readResult.fileHash).toBe(FILE_HASH);

      expect(ctx.stub.events.has('RecordViewed')).toBe(true);
      const event = JSON.parse(ctx.stub.events.get('RecordViewed')!.toString());
      expect(event.viewerEnrollmentId).toBe(PATIENT_ID);
    });

    it('should permit authorized doctor with active grant to read', async () => {
      // Patient grants access
      await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');

      // Doctor reads
      ctx.setClientIdentity(doctorIdentity);
      const readStr = await contract.VerifyAndLogRead(ctx as any, RECORD_ID);
      const readResult = JSON.parse(readStr);

      expect(readResult.fileHash).toBe(FILE_HASH);
      const event = JSON.parse(ctx.stub.events.get('RecordViewed')!.toString());
      expect(event.viewerEnrollmentId).toBe(DOCTOR_ID);
      expect(event.viewerRole).toBe('doctor');
    });

    it('should REJECT doctor read when no grant exists', async () => {
      ctx.setClientIdentity(doctorIdentity);
      await expect(
        contract.VerifyAndLogRead(ctx as any, RECORD_ID)
      ).rejects.toThrow(/Access Denied.*does not have permission/i);
    });

    it('should REJECT doctor read when grant has been revoked', async () => {
      await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');
      await contract.RevokeAccess(ctx as any, RECORD_ID, DOCTOR_ID);

      ctx.setClientIdentity(doctorIdentity);
      await expect(
        contract.VerifyAndLogRead(ctx as any, RECORD_ID)
      ).rejects.toThrow(/revoked/i);
    });

    it('should REJECT doctor read when grant is expired', async () => {
      // Grant valid for one hour relative to the (deterministic) transaction time...
      const txNowMs = ctx.stub.timestampSeconds * 1000;
      await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, new Date(txNowMs + 3600_000).toISOString());

      // ...then advance the ledger clock past expiry.
      ctx.stub.timestampSeconds += 7200;
      ctx.setClientIdentity(doctorIdentity);
      await expect(
        contract.VerifyAndLogRead(ctx as any, RECORD_ID)
      ).rejects.toThrow(/expired/i);
    });

    it('should REJECT an unverified doctor even when a grant exists', async () => {
      await contract.GrantAccess(ctx as any, RECORD_ID, 'doctor_unverified', '0');

      ctx.setClientIdentity(unverifiedDoctorIdentity);
      await expect(
        contract.VerifyAndLogRead(ctx as any, RECORD_ID)
      ).rejects.toThrow(/Access Denied/i);
    });

    it('should REJECT a caller with no role', async () => {
      const noRole = new MockClientIdentity('mallory', 'patient', 'PatientOrgMSP', true);
      noRole.attributes.delete('role');
      ctx.setClientIdentity(noRole);
      await expect(
        contract.VerifyAndLogRead(ctx as any, RECORD_ID)
      ).rejects.toThrow(/Access Denied/i);
    });
  });

  describe('Input validation & key hygiene', () => {
    let ctx: MockContext;

    beforeEach(async () => {
      ctx = new MockContext(patientIdentity);
      await contract.RegisterRecord(ctx as any, RECORD_ID, PATIENT_ID, IPFS_CID, FILE_HASH, RECORD_TYPE);
    });

    it('should REJECT malformed record IDs (separators, spaces, NUL, too long)', async () => {
      for (const bad of ['has space', 'a/b', 'nul\u0000byte', 'x'.repeat(129)]) {
        await expect(
          contract.RegisterRecord(ctx as any, bad, PATIENT_ID, IPFS_CID, FILE_HASH, RECORD_TYPE)
        ).rejects.toThrow(/Invalid recordId/i);
      }
    });

    it('should REJECT malformed doctor IDs on grant', async () => {
      await expect(
        contract.GrantAccess(ctx as any, RECORD_ID, 'doc tor', '0')
      ).rejects.toThrow(/Invalid doctorEnrollmentId/i);
    });

    it('should REJECT invalid or already-past expiresAt values on grant', async () => {
      await expect(contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, 'not-a-date')).rejects.toThrow(/Invalid expiresAt/i);
      await expect(
        contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, new Date(100000).toISOString())
      ).rejects.toThrow(/must be in the future/i);
    });

    it('should fail closed when a stored grant has an unparseable expiry', async () => {
      await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');
      const key = ctx.stub.createCompositeKey('grant', [RECORD_ID, DOCTOR_ID]);
      const tampered = JSON.parse(ctx.stub.state.get(key)!.toString());
      tampered.expiresAt = 'garbage';
      ctx.stub.state.set(key, Buffer.from(JSON.stringify(tampered)));

      ctx.setClientIdentity(doctorIdentity);
      await expect(contract.VerifyAndLogRead(ctx as any, RECORD_ID)).rejects.toThrow(/expired/i);
    });

    it('should store grants under composite keys, never plain GRANT_ keys', async () => {
      await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');
      const keys = Array.from(ctx.stub.state.keys());
      expect(keys.some((k) => k.startsWith('GRANT_'))).toBe(false);
      expect(keys).toContain(ctx.stub.createCompositeKey('grant', [RECORD_ID, DOCTOR_ID]));
    });

    it('should not let a grant composite key be read back as a medical record', async () => {
      await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');
      const key = ctx.stub.createCompositeKey('grant', [RECORD_ID, DOCTOR_ID]);
      await expect(
        contract.VerifyAndLogRead(ctx as any, key)
      ).rejects.toThrow(/does not exist/i);
    });

    it('should REJECT a non-patient identity granting access, even if enrollment IDs match', async () => {
      const impostor = new MockClientIdentity(PATIENT_ID, 'doctor', 'HospitalOrgMSP', true);
      ctx.setClientIdentity(impostor);
      await expect(
        contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0')
      ).rejects.toThrow(/Access Denied/i);
    });
  });

  describe('QueryPatientRecords & GetRecordHistory', () => {
    let ctx: MockContext;

    beforeEach(async () => {
      ctx = new MockContext(patientIdentity);
      await contract.RegisterRecord(
        ctx as any,
        RECORD_ID,
        PATIENT_ID,
        IPFS_CID,
        FILE_HASH,
        RECORD_TYPE
      );
      await contract.RegisterRecord(
        ctx as any,
        'rec_uuid_002',
        PATIENT_ID,
        'QmAnotherCID',
        'hash2',
        'PRESCRIPTION'
      );
    });

    it('should return all records for the patient', async () => {
      const recordsStr = await contract.QueryPatientRecords(ctx as any, PATIENT_ID);
      const records = JSON.parse(recordsStr);
      expect(records.length).toBe(2);
      expect(records.map((r: any) => r.recordId)).toContain(RECORD_ID);
      expect(records.map((r: any) => r.recordId)).toContain('rec_uuid_002');
    });

    it('should retrieve full immutable ledger history for a record', async () => {
      // Mutate state to populate history
      await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');

      const historyStr = await contract.GetRecordHistory(ctx as any, RECORD_ID);
      const history = JSON.parse(historyStr);
      expect(Array.isArray(history)).toBe(true);
      expect(history.length).toBeGreaterThanOrEqual(1);
      expect(history[0].txId).toBeDefined();
      expect(history[0].value.recordId).toBe(RECORD_ID);
      expect(history[0].timestamp).toBe(new Date(ctx.stub.timestampSeconds * 1000).toISOString());
    });

    describe('QueryPatientRecords access control', () => {
      it('should REJECT a patient querying another patient', async () => {
        ctx.setClientIdentity(unauthorizedUserIdentity);
        await expect(contract.QueryPatientRecords(ctx as any, PATIENT_ID)).rejects.toThrow(/Access Denied/i);
      });

      it('should REJECT identities with no role', async () => {
        const noRole = new MockClientIdentity('mallory', 'doctor', 'HospitalOrgMSP', true);
        noRole.attributes.delete('role');
        ctx.setClientIdentity(noRole);
        await expect(contract.QueryPatientRecords(ctx as any, PATIENT_ID)).rejects.toThrow(/Access Denied/i);
      });

      it('should REJECT unverified doctors and unverified admins', async () => {
        ctx.setClientIdentity(unverifiedDoctorIdentity);
        await expect(contract.QueryPatientRecords(ctx as any, PATIENT_ID)).rejects.toThrow(/Access Denied/i);

        ctx.setClientIdentity(new MockClientIdentity('admin_x', 'admin', 'HospitalOrgMSP', false));
        await expect(contract.QueryPatientRecords(ctx as any, PATIENT_ID)).rejects.toThrow(/Access Denied/i);
      });

      it('should show a verified doctor ONLY the records they hold an active grant for', async () => {
        ctx.setClientIdentity(doctorIdentity);
        expect(JSON.parse(await contract.QueryPatientRecords(ctx as any, PATIENT_ID))).toHaveLength(0);

        ctx.setClientIdentity(patientIdentity);
        await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');

        ctx.setClientIdentity(doctorIdentity);
        const visible = JSON.parse(await contract.QueryPatientRecords(ctx as any, PATIENT_ID));
        expect(visible.map((r: any) => r.recordId)).toEqual([RECORD_ID]);

        ctx.setClientIdentity(patientIdentity);
        await contract.RevokeAccess(ctx as any, RECORD_ID, DOCTOR_ID);
        ctx.setClientIdentity(doctorIdentity);
        expect(JSON.parse(await contract.QueryPatientRecords(ctx as any, PATIENT_ID))).toHaveLength(0);
      });

      it('should let a verified admin list all of a patient\'s records', async () => {
        ctx.setClientIdentity(new MockClientIdentity('admin_hospital', 'admin', 'HospitalOrgMSP', true));
        expect(JSON.parse(await contract.QueryPatientRecords(ctx as any, PATIENT_ID))).toHaveLength(2);
      });
    });

    describe('GetRecordHistory access control', () => {
      it('should REJECT strangers, other patients and doctors without a grant', async () => {
        for (const who of [unauthorizedUserIdentity, doctorIdentity, unverifiedDoctorIdentity]) {
          ctx.setClientIdentity(who);
          await expect(contract.GetRecordHistory(ctx as any, RECORD_ID)).rejects.toThrow(/Access Denied/i);
        }
      });

      it('should allow a doctor with an active grant and deny them after revocation', async () => {
        await contract.GrantAccess(ctx as any, RECORD_ID, DOCTOR_ID, '0');

        ctx.setClientIdentity(doctorIdentity);
        await expect(contract.GetRecordHistory(ctx as any, RECORD_ID)).resolves.toBeDefined();

        ctx.setClientIdentity(patientIdentity);
        await contract.RevokeAccess(ctx as any, RECORD_ID, DOCTOR_ID);
        ctx.setClientIdentity(doctorIdentity);
        await expect(contract.GetRecordHistory(ctx as any, RECORD_ID)).rejects.toThrow(/Access Denied/i);
      });

      it('should allow a verified admin (audit) but not an unverified one', async () => {
        ctx.setClientIdentity(new MockClientIdentity('admin_hospital', 'admin', 'HospitalOrgMSP', true));
        await expect(contract.GetRecordHistory(ctx as any, RECORD_ID)).resolves.toBeDefined();

        ctx.setClientIdentity(new MockClientIdentity('admin_x', 'admin', 'HospitalOrgMSP', false));
        await expect(contract.GetRecordHistory(ctx as any, RECORD_ID)).rejects.toThrow(/Access Denied/i);
      });

      it('should report a clear error for unknown records', async () => {
        await expect(contract.GetRecordHistory(ctx as any, 'rec_missing')).rejects.toThrow(/does not exist/i);
      });
    });
  });

  describe('AccessControlUtil', () => {
    it('should derive the enrollment ID from the certificate CN when hf.EnrollmentID is absent', () => {
      const id = new MockClientIdentity('doctor_cn', 'doctor', 'HospitalOrgMSP', true);
      id.attributes.delete('hf.EnrollmentID');
      const details = AccessControlUtil.getClientDetails(new MockContext(id) as any);
      expect(details.enrollmentId).toBe('doctor_cn');
      expect(details.role).toBe('doctor');
      expect(details.isVerified).toBe(true);
    });

    it('should treat a missing role as null and fail assertRole', () => {
      const id = new MockClientIdentity('nobody', 'patient', 'PatientOrgMSP', true);
      id.attributes.delete('role');
      const ctx = new MockContext(id) as any;
      expect(AccessControlUtil.getClientDetails(ctx).role).toBeNull();
      expect(() => AccessControlUtil.assertRole(ctx, ['patient'])).toThrow(/Access Denied/);
    });

    it('should accept an allowed role and reject others', () => {
      const ctx = new MockContext(new MockClientIdentity('p', 'Patient', 'PatientOrgMSP', true)) as any;
      expect(AccessControlUtil.assertRole(ctx, ['patient']).role).toBe('patient'); // case-insensitive
      expect(() => AccessControlUtil.assertRole(ctx, ['admin'])).toThrow(/Access Denied/);
    });

    it('should reject unverified identities in assertVerified', () => {
      const ctx = new MockContext(new MockClientIdentity('d', 'doctor', 'HospitalOrgMSP', false)) as any;
      expect(() => AccessControlUtil.assertVerified(AccessControlUtil.getClientDetails(ctx))).toThrow(/not verified/);
    });
  });
});
