'use client';

import React, { useState, useEffect } from 'react';
import { UserProfile, MedicalRecordItem } from '../../lib/types';
import { WebCryptoService } from '../../lib/crypto/webCrypto';
import { KeyStore } from '../../lib/crypto/keyStore';
import { ApiClient } from '../../lib/api';
import { Upload, FileText, Lock, Share2, History, AlertCircle, CheckCircle } from 'lucide-react';

interface PatientPortalProps {
  currentUser: UserProfile;
  onViewHistory: (recordId: string) => void;
}

export const PatientPortal: React.FC<PatientPortalProps> = ({ currentUser, onViewHistory }) => {
  const [records, setRecords] = useState<MedicalRecordItem[]>([]);
  const [uploading, setUploading] = useState(false);
  const [title, setTitle] = useState('');
  const [recordType, setRecordType] = useState('LAB_REPORT');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [doctors, setDoctors] = useState<UserProfile[]>([]);
  const [grantModalRecord, setGrantModalRecord] = useState<MedicalRecordItem | null>(null);
  const [selectedDoctorId, setSelectedDoctorId] = useState('');
  const [granting, setGranting] = useState(false);

  useEffect(() => {
    loadRecords();
    loadDoctors();
  }, [currentUser]);

  const loadRecords = async () => {
    try {
      const data = await ApiClient.listPatientRecords(currentUser.enrollmentId);
      setRecords(data);
    } catch {
      // Ignored
    }
  };

  const loadDoctors = async () => {
    try {
      const docs = await ApiClient.listDoctors();
      setDoctors(docs);
    } catch {
      // Ignored
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile || !title) return;

    try {
      setUploading(true);
      const fileBuffer = await selectedFile.arrayBuffer();

      // 1. Calculate SHA-256 Checksum of the plain file buffer (matches ledger invariant)
      const fileHash = await WebCryptoService.computeSHA256(fileBuffer);

      // 2. Generate unique per-file AES-256-GCM symmetric key
      const aesKey = await WebCryptoService.generateAESKey();

      // 3. Encrypt file buffer with AES-256-GCM
      const encrypted = await WebCryptoService.encryptFile(fileBuffer, aesKey);

      // 4. Wrap AES key with Patient's RSA Public Key
      const userPEM = currentUser.publicKeyPEM || (currentUser as any).publicKey || (currentUser as any).public_key;
      const patientPublicKey = await WebCryptoService.importPublicKeyPEM(userPEM);
      const wrappedAESKey = await WebCryptoService.wrapKey(aesKey, patientPublicKey);

      // 5. Submit encrypted payload, wrapped key, and file hash to backend gateway
      await ApiClient.uploadRecord({
        recordType,
        title,
        fileHash,
        encryptedFileBase64: encrypted.ciphertextBase64,
        encryptedSymmetricKey: wrappedAESKey,
        iv: encrypted.ivBase64,
        authTag: encrypted.authTagBase64,
        mimeType: selectedFile.type || 'application/octet-stream',
      });

      setTitle('');
      setSelectedFile(null);
      await loadRecords();
      alert('Record encrypted and stored on Hyperledger Fabric ledger successfully!');
    } catch (err: any) {
      alert(`Upload error: ${err.message}`);
    } finally {
      setUploading(false);
    }
  };

  const handleGrantAccess = async () => {
    if (!grantModalRecord || !selectedDoctorId) return;

    try {
      setGranting(true);
      const targetDoctor = doctors.find((d) => d.enrollmentId === selectedDoctorId);
      if (!targetDoctor) throw new Error('Doctor not found');

      // 1. Retrieve Patient's Private Key from IndexedDB
      const patientPrivateKey = await KeyStore.getPrivateKey(currentUser.enrollmentId);
      if (!patientPrivateKey) throw new Error('Patient private key not found in local IndexedDB');

      // 2. Fetch record read details (contains patient's wrapped AES key)
      const recordRead = await ApiClient.getRecordForReading(grantModalRecord.record_id);

      // 3. Unwrap AES key locally in browser using patient private key
      const aesKey = await WebCryptoService.unwrapKey(
        recordRead.encryptedSymmetricKey,
        patientPrivateKey
      );

      // 4. Wrap AES key using target Doctor's RSA Public Key
      const docPEM = targetDoctor.publicKeyPEM || (targetDoctor as any).publicKey || (targetDoctor as any).public_key;
      const doctorPublicKey = await WebCryptoService.importPublicKeyPEM(docPEM);
      const wrappedForDoctor = await WebCryptoService.wrapKey(aesKey, doctorPublicKey);

      // 5. Submit grant to ledger and PostgreSQL
      await ApiClient.grantAccess(grantModalRecord.record_id, {
        doctorEnrollmentId: selectedDoctorId,
        encryptedSymmetricKey: wrappedForDoctor,
        iv: recordRead.iv,
        authTag: recordRead.authTag,
        expiresAt: '0', // Permanent or date
      });

      alert(`Access granted to Dr. ${selectedDoctorId}!`);
      setGrantModalRecord(null);
    } catch (err: any) {
      alert(`Grant error: ${err.message}`);
    } finally {
      setGranting(false);
    }
  };

  const handleRevoke = async (recordId: string, doctorId: string) => {
    if (!confirm(`Revoke access for doctor '${doctorId}'?`)) return;
    try {
      await ApiClient.revokeAccess(recordId, doctorId);
      alert('Doctor access revoked on ledger.');
    } catch (err: any) {
      alert(`Revocation error: ${err.message}`);
    }
  };

  return (
    <div className="space-y-8">
      {/* Upload Box */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
        <div className="flex items-center space-x-3 mb-6">
          <div className="h-9 w-9 rounded-lg bg-blue-600/20 text-blue-400 flex items-center justify-center">
            <Upload className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-white">Upload New Health Record</h2>
            <p className="text-xs text-slate-400">Encrypted with AES-256-GCM before transmission</p>
          </div>
        </div>

        <form onSubmit={handleUpload} className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">Record Title</label>
            <input
              type="text"
              required
              placeholder="e.g. Annual Blood Panel"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full bg-slate-800/60 border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">Category</label>
            <select
              value={recordType}
              onChange={(e) => setRecordType(e.target.value)}
              className="w-full bg-slate-800/60 border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-white focus:outline-none focus:border-blue-500"
            >
              <option value="LAB_REPORT">Lab Report</option>
              <option value="PRESCRIPTION">Prescription</option>
              <option value="SCAN">Medical Scan / X-Ray</option>
              <option value="DIAGNOSIS">Clinical Diagnosis</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">Document File</label>
            <input
              type="file"
              required
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              className="w-full text-xs text-slate-400 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-blue-600 file:text-white hover:file:bg-blue-500"
            />
          </div>

          <div className="md:col-span-3 flex justify-end">
            <button
              type="submit"
              disabled={uploading}
              className="bg-blue-600 hover:bg-blue-500 text-white px-5 py-2 rounded-lg text-xs font-semibold transition flex items-center space-x-2 shadow-lg shadow-blue-600/30 disabled:opacity-50"
            >
              <Lock className="w-4 h-4" />
              <span>{uploading ? 'Encrypting & Pinning to IPFS...' : 'Encrypt & Upload to Ledger'}</span>
            </button>
          </div>
        </form>
      </div>

      {/* Health Timeline */}
      <div className="space-y-4">
        <h3 className="text-base font-bold text-white flex items-center space-x-2">
          <FileText className="w-5 h-5 text-blue-400" />
          <span>My Health Records ({records.length})</span>
        </h3>

        {records.length === 0 ? (
          <div className="bg-slate-900/50 border border-slate-800/80 rounded-2xl p-12 text-center text-slate-400">
            <AlertCircle className="w-8 h-8 mx-auto text-slate-600 mb-3" />
            <p className="text-sm">No medical records uploaded yet.</p>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {records.map((rec) => (
              <div
                key={rec.record_id}
                className="bg-slate-900 border border-slate-800 rounded-xl p-5 hover:border-slate-700 transition space-y-4"
              >
                <div className="flex items-start justify-between">
                  <div>
                    <span className="inline-block px-2 py-0.5 rounded text-[10px] font-bold bg-blue-950 text-blue-400 border border-blue-900 mb-1.5">
                      {rec.record_type}
                    </span>
                    <h4 className="font-semibold text-white text-sm">{rec.title}</h4>
                    <p className="text-[11px] text-slate-400 font-mono mt-0.5">ID: {rec.record_id}</p>
                  </div>
                  <div className="flex items-center space-x-1 text-emerald-400 bg-emerald-950/40 border border-emerald-900 px-2 py-0.5 rounded text-[11px]">
                    <CheckCircle className="w-3.5 h-3.5" />
                    <span>Fabric Anchored</span>
                  </div>
                </div>

                <div className="bg-slate-950/60 rounded-lg p-2.5 text-xs font-mono space-y-1 text-slate-400 border border-slate-800/60">
                  <div className="truncate">
                    <span className="text-slate-500">IPFS CID:</span> {rec.ipfs_cid}
                  </div>
                  <div className="truncate">
                    <span className="text-slate-500">SHA-256:</span> {rec.file_hash}
                  </div>
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-slate-800/80">
                  <button
                    onClick={() => setGrantModalRecord(rec)}
                    className="flex items-center space-x-1.5 text-xs text-blue-400 hover:text-blue-300 font-semibold"
                  >
                    <Share2 className="w-3.5 h-3.5" />
                    <span>Grant Doctor Access</span>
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
        )}
      </div>

      {/* Grant Doctor Modal */}
      {grantModalRecord && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full p-6 space-y-4">
            <h3 className="font-bold text-white text-base">Grant Access to Verified Doctor</h3>
            <p className="text-xs text-slate-400">
              Your browser will unwrap the file key and re-encrypt it using the doctor's public key.
            </p>

            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">Select Doctor</label>
              <select
                value={selectedDoctorId}
                onChange={(e) => setSelectedDoctorId(e.target.value)}
                className="w-full bg-slate-800/60 border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-white focus:outline-none focus:border-blue-500"
              >
                <option value="">-- Choose a doctor --</option>
                {doctors.map((d) => (
                  <option key={d.enrollmentId} value={d.enrollmentId}>
                    {d.fullName || d.enrollmentId} {d.isVerified ? '✓ (Verified)' : '(Pending)'}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex justify-end space-x-3 pt-3">
              <button
                onClick={() => setGrantModalRecord(null)}
                className="px-4 py-2 rounded-lg text-xs font-semibold text-slate-400 hover:text-white"
              >
                Cancel
              </button>
              <button
                onClick={handleGrantAccess}
                disabled={granting || !selectedDoctorId}
                className="bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded-lg text-xs font-semibold transition disabled:opacity-50"
              >
                {granting ? 'Re-encrypting Key...' : 'Grant Access'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
