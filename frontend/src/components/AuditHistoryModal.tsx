'use client';

import React, { useState, useEffect } from 'react';
import { ApiClient } from '../lib/api';
import { LedgerHistoryEntry, AuditLogEntry } from '../lib/types';
import { History, X, Shield, Clock, Database } from 'lucide-react';

interface AuditHistoryModalProps {
  recordId: string | null;
  onClose: () => void;
}

export const AuditHistoryModal: React.FC<AuditHistoryModalProps> = ({ recordId, onClose }) => {
  const [ledgerHistory, setLedgerHistory] = useState<LedgerHistoryEntry[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (recordId) {
      loadAudit();
    }
  }, [recordId]);

  const loadAudit = async () => {
    if (!recordId) return;
    try {
      setLoading(true);
      const data = await ApiClient.getAudit(recordId);
      setLedgerHistory(data.ledgerHistory || []);
      setAuditLogs(data.auditLogs || []);
    } catch (err: any) {
      alert(`Audit fetch failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  if (!recordId) return null;

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-3xl w-full p-6 relative shadow-2xl max-h-[85vh] flex flex-col">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 text-slate-400 hover:text-white"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="flex items-center space-x-3 mb-6">
          <div className="h-10 w-10 rounded-xl bg-blue-600/20 text-blue-400 flex items-center justify-center">
            <History className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-white">Immutable Fabric Ledger Audit Trail</h2>
            <p className="text-xs text-slate-400 font-mono">Record Key: {recordId}</p>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto space-y-6 pr-2">
          {/* Fabric getHistoryForKey Native Block Trace */}
          <div className="space-y-3">
            <h3 className="text-xs font-bold uppercase tracking-wider text-blue-400 flex items-center space-x-1.5">
              <Shield className="w-3.5 h-3.5" />
              <span>Native Fabric Ledger Trace (getHistoryForKey)</span>
            </h3>

            {ledgerHistory.length === 0 ? (
              <p className="text-xs text-slate-500 italic">No ledger transaction history found.</p>
            ) : (
              <div className="space-y-2">
                {ledgerHistory.map((item, idx) => (
                  <div
                    key={item.txId || idx}
                    className="bg-slate-950/70 border border-slate-800/80 rounded-xl p-3.5 space-y-1.5 font-mono text-xs"
                  >
                    <div className="flex items-center justify-between text-slate-400">
                      <span className="text-blue-300 font-semibold truncate max-w-xs">Tx: {item.txId}</span>
                      <span className="text-[11px] text-slate-500">{new Date(item.timestamp).toLocaleString()}</span>
                    </div>
                    <div className="text-slate-300">
                      Action: {item.isDelete ? 'STATE_DELETED' : 'STATE_MUTATED'}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Synchronized Block Chaincode Events */}
          <div className="space-y-3">
            <h3 className="text-xs font-bold uppercase tracking-wider text-emerald-400 flex items-center space-x-1.5">
              <Database className="w-3.5 h-3.5" />
              <span>Block Chaincode Events Stream (PostgreSQL Synced)</span>
            </h3>

            {auditLogs.length === 0 ? (
              <p className="text-xs text-slate-500 italic">No chaincode events recorded.</p>
            ) : (
              <div className="space-y-2">
                {auditLogs.map((log) => (
                  <div
                    key={log.id}
                    className="bg-slate-950/70 border border-slate-800/80 rounded-xl p-3.5 space-y-1.5 font-mono text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-400 border border-emerald-900">
                        {log.event_type}
                      </span>
                      <span className="text-[11px] text-slate-500">{new Date(log.timestamp).toLocaleString()}</span>
                    </div>
                    <div className="text-slate-400">
                      Actor: <span className="text-slate-200">{log.actor_enrollment_id}</span> ({log.actor_msp_id})
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
