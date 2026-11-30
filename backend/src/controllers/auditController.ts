import { Request, Response, NextFunction } from 'express';
import { ContractService } from '../services/contractService';
import { DBService } from '../database/db';
import { HttpError } from '../errors';
import { assertCanViewRecord } from '../security/authorization';

export class AuditController {
  public static async getRecordAudit(req: Request, res: Response, Next: NextFunction): Promise<void> {
    try {
      const { id } = req.params;
      const auth = req.auth!;

      const record = await DBService.getRecord(id);
      if (!record) throw new HttpError(404, `Record '${id}' not found.`);
      await assertCanViewRecord(auth, record);

      // 1. Ledger History from Fabric getHistoryForKey (signed as the caller; chaincode enforces ACL too)
      const ledgerHistory = await ContractService.getRecordHistory(id, auth.enrollmentId);

      // 2. Off-chain synced audit logs from PostgreSQL
      const dbAuditLogs = await DBService.getAuditLogs(id);

      res.status(200).json({
        data: {
          recordId: id,
          ledgerHistory,
          auditLogs: dbAuditLogs
        }
      });
    } catch (err: any) {
      Next(err);
    }
  }
}
