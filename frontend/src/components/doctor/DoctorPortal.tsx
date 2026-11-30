'use client';

import React, { useState } from 'react';
import { UserProfile } from '../../lib/types';
import { WebCryptoService } from '../../lib/crypto/webCrypto';
import { KeyStore } from '../../lib/crypto/keyStore';
import { ApiClient } from '../../lib/api';
import { ShieldCheck, Search, FileText, CheckCircle2, AlertTriangle, Download, History, Eye } from 'lucide-react';

interface DoctorPortalProps {
  currentUser: UserProfile;
  onViewHistory: (recordId: string) => void;
}

export const DoctorPortal: React.FC<DoctorPortalProps> = ({ currentUser, onViewHistory }) => {
  const [patientId, setPatientId] = useState('');
  const [records, setRecords] = useState<any[]>([]);
  const [searching, setSearching] = useState(false);
  const [viewingRecord, setViewingRecord] = useState<any | null>(null);
  const [decryptedContent, setDecryptedContent] = useState<string | null>(null);
  const [hashMatches, setHashMatches] = useState<boolean | null>(null);
  const [reading, setReading] = useState(false);

  const handleSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!patientId) return;

    try {
      setSearching(true);
      const data = await ApiClient.listPatientRecords(patientId);
      setRecords(data);
    } catch (err: any) {
      alert(`Lookup error: ${err.message}`);
    } finally {
      setSearching(false);
    }
  };

  const handleReadRecord = async (recordId: string) => {
    try {
      setReading(true);
      setViewingRecord(null);
      setDecryptedContent(null);
      setHashMatches(null);

      // 1. Fetch record payload & verification from backend
      const data = await ApiClient.getRecordForReading(recordId);

      // 2. Retrieve Doctor's RSA Private Key from local IndexedDB
      const doctorPrivateKey = await KeyStore.getPrivateKey(currentUser.enrollmentId);
      if (!doctorPrivateKey) {
        throw new Error('Doctor private key not found in IndexedDB. Please enroll or restore keys.');
      }

      // 3. Unwrap symmetric AES key with Doctor's private key
      const aesKey = await WebCryptoService.unwrapKey(data.encryptedSymmetricKey, doctorPrivateKey);

      // 4. Decrypt ciphertext from IPFS using unwrapped AES key
      const decryptedBuffer = await WebCryptoService.decryptFile(
        data.encryptedFileBase64,
        data.iv,
        data.authTag,
        aesKey
      );

      // 5. Calculate SHA-256 checksum of decrypted buffer & assert against ledger
      const calculatedHash = await WebCryptoService.computeSHA256(decryptedBuffer);
      const isIntegrityVerified = calculatedHash === data.ledgerVerification.fileHash;

      setHashMatches(isIntegrityVerified);
      setViewingRecord(data);

      // Render content
      const textDecoder = new TextDecoder();
      setDecryptedContent(textDecoder.decode(decryptedBuffer));
    } catch (err: any) {
      alert(`Decryption / Read error: ${err.message}`);
    } finally {
      setReading(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* Doctor Verification Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 flex items-center justify-between shadow-xl">
        <div className="flex items-center space-x-3">
          <div className="h-10 w-10 rounded-xl bg-emerald-600/20 text-emerald-400 flex items-center justify-center font-bold">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-base font-bold text-white flex items-center space-x-2">
              <span>{currentUser.fullName || currentUser.enrollmentId}</span>
              {currentUser.isVerified ? (
                <span className="bg-emerald-950 text-emerald-400 border border-emerald-800 px-2 py-0.5 rounded text-[10px] font-bold">
                  HospitalOrgMSP Verified Doctor
                </span>
              ) : (
                <span className="bg-amber-950 text-amber-400 border border-amber-800 px-2 py-0.5 rounded text-[10px] font-bold">
                  Pending Admin Verification
                </span>
              )}
            </h2>
            <p className="text-xs text-slate-400">MSP: {currentUser.mspId} • Fabric X.509 Cert Active</p>
          </div>
        </div>
      </div>

      {/* Patient Search */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
        <h3 className="text-sm font-bold text-white mb-4">Patient Record Lookup</h3>
        <form onSubmit={handleSearch} className="flex space-x-3">
          <input
            type="text"
            required
            placeholder="Enter Patient Enrollment ID (e.g. patient_alice)"
            value={patientId}
            onChange={(e) => setPatientId(e.target.value.trim())}
            className="flex-1 bg-slate-800/60 border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
          />
          <button
            type="submit"
            disabled={searching}
            className="bg-emerald-600 hover:bg-emerald-500 text-white px-5 py-2 rounded-lg text-xs font-semibold transition flex items-center space-x-2 shadow-lg shadow-emerald-600/30 disabled:opacity-50"
          >
            <Search className="w-4 h-4" />
            <span>{searching ? 'Querying...' : 'Find Records'}</span>
          </button>
        </form>
      </div>

      {/* Record Results */}
      {records.length > 0 && (
        <div className="space-y-4">
          <h3 className="text-sm font-bold text-white">Records for {patientId} ({records.length})</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {records.map((rec) => (
              <div
                key={rec.record_id}
                className="bg-slate-900 border border-slate-800 rounded-xl p-5 hover:border-slate-700 transition space-y-4"
              >
                <div>
                  <span className="inline-block px-2 py-0.5 rounded text-[10px] font-bold bg-blue-950 text-blue-400 border border-blue-900 mb-1.5">
                    {rec.record_type}
                  </span>
                  <h4 className="font-semibold text-white text-sm">{rec.title}</h4>
                  <p className="text-[11px] text-slate-400 font-mono mt-0.5">ID: {rec.record_id}</p>
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-slate-800/80">
                  <button
                    onClick={() => handleReadRecord(rec.record_id)}
                    disabled={reading}
                    className="flex items-center space-x-1.5 text-xs text-emerald-400 hover:text-emerald-300 font-semibold"
                  >
                    <Eye className="w-3.5 h-3.5" />
                    <span>Decrypt & Verify</span>
                  </button>

                  <button
                    onClick={() => onViewHistory(rec.record_id)}
                    className="flex items-center space-x-1.5 text-xs text-slate-400 hover:text-slate-200"
                  >
                    <History className="w-3.5 h-3.5" />
                    <span>Audit Trail</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Decrypted Document Viewer Modal */}
      {viewingRecord && (
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-bold text-white flex items-center space-x-2">
              <FileText className="w-5 h-5 text-emerald-400" />
              <span>Decrypted Document: {viewingRecord.title}</span>
            </h3>

            {hashMatches ? (
              <div className="flex items-center space-x-1.5 bg-emerald-950/60 border border-emerald-800 text-emerald-400 px-3 py-1 rounded-lg text-xs font-bold">
                <CheckCircle2 className="w-4 h-4" />
                <span>SHA-256 Ledger Verified</span>
              </div>
            ) : (
              <div className="flex items-center space-x-1.5 bg-red-950/60 border border-red-800 text-red-400 px-3 py-1 rounded-lg text-xs font-bold">
                <AlertTriangle className="w-4 h-4" />
                <span>Hash Mismatch Warning</span>
              </div>
            )}
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 font-mono text-xs text-slate-300 overflow-auto max-h-60 whitespace-pre-wrap">
            {decryptedContent || 'No plaintext preview available.'}
          </div>
        </div>
      )}
    </div>
  );
};
