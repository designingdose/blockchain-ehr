import { config } from '../config/environment';
import { HttpError, ServiceUnavailableError } from '../errors';
import { GatewayProvider } from './gatewayProvider';

export interface LedgerRecord {
  docType: string;
  recordId: string;
  patientEnrollmentId: string;
  creatorEnrollmentId: string;
  creatorMSP: string;
  ipfsCid: string;
  fileHash: string;
  recordType: string;
  createdAt: string;
  updatedAt: string;
}

export class ContractService {
  // In-memory fallback mock for standalone / testing without live network
  private static mockLedger = new Map<string, LedgerRecord>();
  private static mockGrants = new Map<string, any>();
  private static mockHistory = new Map<string, any[]>();

  /**
   * Returns a contract that signs as `callerEnrollmentId` (live mode), or null ONLY when in-memory mocks
   * are explicitly allowed (tests / local demo). A missing gateway is an error, never a silent mock.
   */
  private static async getContract(callerEnrollmentId?: string): Promise<any | null> {
    if (config.fabric.liveEnabled) {
      if (!callerEnrollmentId) {
        throw new HttpError(401, 'A caller identity is required to sign this ledger operation.');
      }
      return GatewayProvider.contractFor(callerEnrollmentId);
    }
    if (config.allowMocks) return null;
    throw new ServiceUnavailableError(
      'Fabric gateway is not configured. Set FABRIC_LIVE_ENABLED=true for a live network, or ALLOW_MOCKS=true for a local demo only.'
    );
  }

  /** Translate chaincode / gateway failures into meaningful HTTP errors. */
  private static mapFabricError(err: any): never {
    const detail = [err?.message, ...(err?.details || []).map((d: any) => d?.message)].filter(Boolean).join(' | ');
    if (/Access Denied/i.test(detail)) throw new HttpError(403, detail);
    if (/already exists/i.test(detail)) throw new HttpError(409, detail);
    if (/does not exist|not found/i.test(detail)) throw new HttpError(404, detail);
    if (/Invalid |required/i.test(detail) && /chaincode|endorse|EHRContract/i.test(detail)) throw new HttpError(400, detail);
    throw err;
  }

  private static async submit(contract: any, fn: string, ...args: string[]): Promise<any> {
    try {
      return JSON.parse(Buffer.from(await contract.submitTransaction(fn, ...args)).toString('utf8'));
    } catch (err) {
      return this.mapFabricError(err);
    }
  }

  private static async evaluate(contract: any, fn: string, ...args: string[]): Promise<any> {
    try {
      return JSON.parse(Buffer.from(await contract.evaluateTransaction(fn, ...args)).toString('utf8'));
    } catch (err) {
      return this.mapFabricError(err);
    }
  }

  public static async registerRecord(params: {
    recordId: string;
    patientEnrollmentId: string;
    ipfsCid: string;
    fileHash: string;
    recordType: string;
    callerEnrollmentId: string;
    callerMSP: string;
  }): Promise<LedgerRecord> {
    const contract = await this.getContract(params.callerEnrollmentId);
    if (contract) {
      return this.submit(contract, 'RegisterRecord', params.recordId, params.patientEnrollmentId, params.ipfsCid, params.fileHash, params.recordType);
    }

    // Mock fallback
    const now = new Date().toISOString();
    const record: LedgerRecord = {
      docType: 'medicalRecord',
      recordId: params.recordId,
      patientEnrollmentId: params.patientEnrollmentId,
      creatorEnrollmentId: params.callerEnrollmentId,
      creatorMSP: params.callerMSP,
      ipfsCid: params.ipfsCid,
      fileHash: params.fileHash,
      recordType: params.recordType.toUpperCase(),
      createdAt: now,
      updatedAt: now
    };

    this.mockLedger.set(params.recordId, record);
    if (!this.mockHistory.has(params.recordId)) {
      this.mockHistory.set(params.recordId, []);
    }
    this.mockHistory.get(params.recordId)!.push({
      txId: `tx_${Date.now()}`,
      timestamp: now,
      isDelete: false,
      value: record
    });

    return record;
  }

  public static async grantAccess(params: {
    recordId: string;
    doctorEnrollmentId: string;
    expiresAt?: string;
    callerEnrollmentId: string;
  }): Promise<any> {
    const contract = await this.getContract(params.callerEnrollmentId);
    if (contract) {
      return this.submit(contract, 'GrantAccess', params.recordId, params.doctorEnrollmentId, params.expiresAt || '0');
    }

    const grant = {
      recordId: params.recordId,
      granteeEnrollmentId: params.doctorEnrollmentId,
      grantedBy: params.callerEnrollmentId,
      grantedAt: new Date().toISOString(),
      expiresAt: params.expiresAt || '0',
      isActive: true
    };
    this.mockGrants.set(`${params.recordId}_${params.doctorEnrollmentId}`, grant);
    return grant;
  }

  public static async revokeAccess(params: {
    recordId: string;
    doctorEnrollmentId: string;
    callerEnrollmentId: string;
  }): Promise<any> {
    const contract = await this.getContract(params.callerEnrollmentId);
    if (contract) {
      return this.submit(contract, 'RevokeAccess', params.recordId, params.doctorEnrollmentId);
    }

    const key = `${params.recordId}_${params.doctorEnrollmentId}`;
    const grant = this.mockGrants.get(key);
    if (grant) {
      grant.isActive = false;
      return grant;
    }
    return { recordId: params.recordId, doctorEnrollmentId: params.doctorEnrollmentId, isActive: false };
  }

  public static async verifyAndLogRead(params: {
    recordId: string;
    callerEnrollmentId: string;
    callerRole: string;
  }): Promise<{ recordId: string; ipfsCid: string; fileHash: string; recordType: string }> {
    const contract = await this.getContract(params.callerEnrollmentId);
    if (contract) {
      return this.submit(contract, 'VerifyAndLogRead', params.recordId);
    }

    const record = this.mockLedger.get(params.recordId);
    if (!record) throw new Error(`Record '${params.recordId}' not found on ledger.`);

    return {
      recordId: record.recordId,
      ipfsCid: record.ipfsCid,
      fileHash: record.fileHash,
      recordType: record.recordType
    };
  }

  public static async getRecordHistory(recordId: string, callerEnrollmentId?: string): Promise<any[]> {
    const contract = await this.getContract(callerEnrollmentId);
    if (contract) {
      return this.evaluate(contract, 'GetRecordHistory', recordId);
    }

    return this.mockHistory.get(recordId) || [];
  }
}
