import { DBService } from '../database/db';

export class EventListenerService {
  private static isListening = false;

  /**
   * Initializes the Fabric block/chaincode event listener and mirrors
   * RecordAdded, AccessGranted, AccessRevoked, and RecordViewed events into Postgres.
   */
  public static async start(): Promise<void> {
    if (this.isListening) return;
    this.isListening = true;

    // TODO(Phase 2): subscribe with `network.getChaincodeEvents(chaincodeName, { startBlock })` using a
    // dedicated read-only service identity from the vault, persist txId/blockNumber and checkpoint the
    // last processed block. Until then audit rows are written by the controllers (not ledger-sourced).
    console.warn('EventListenerService: ledger event streaming is not implemented yet; audit rows are controller-generated.');
  }

  /**
   * Dispatch and ingest an event into audit logs
   */
  public static async processEvent(event: {
    eventName: string;
    txId: string;
    blockNumber?: number;
    payload: any;
  }): Promise<void> {
    const { eventName, txId, blockNumber, payload } = event;

    const recordId = payload.recordId || 'unknown';
    const actorId = payload.creatorEnrollmentId || payload.doctorEnrollmentId || payload.viewerEnrollmentId || payload.patientEnrollmentId || 'system';
    const actorMSP = payload.viewerMSP || payload.creatorMSP || 'HospitalOrgMSP';

    await DBService.insertAuditLog({
      tx_id: txId,
      block_number: blockNumber,
      record_id: recordId,
      event_type: eventName,
      actor_enrollment_id: actorId,
      actor_msp_id: actorMSP,
      timestamp: new Date(payload.timestamp || Date.now()),
      details: payload
    });
  }
}
