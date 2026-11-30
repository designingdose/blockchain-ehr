'use client';

import React, { useState, useEffect } from 'react';
import { UserProfile } from '../../lib/types';
import { ApiClient } from '../../lib/api';
import { Building2, CheckCircle2, Server, Database, Activity, RefreshCw } from 'lucide-react';

interface AdminPortalProps {
  currentUser: UserProfile;
}

export const AdminPortal: React.FC<AdminPortalProps> = ({ currentUser }) => {
  const [doctors, setDoctors] = useState<UserProfile[]>([]);
  const [verifying, setVerifying] = useState<string | null>(null);

  useEffect(() => {
    loadDoctors();
  }, []);

  const loadDoctors = async () => {
    try {
      const data = await ApiClient.listDoctors();
      setDoctors(data);
    } catch {
      // Ignored
    }
  };

  const handleVerify = async (doctorId: string) => {
    try {
      setVerifying(doctorId);
      await ApiClient.verifyDoctor(doctorId);
      await loadDoctors();
      alert(`Doctor '${doctorId}' verified successfully in HospitalOrgMSP!`);
    } catch (err: any) {
      alert(`Verification failed: ${err.message}`);
    } finally {
      setVerifying(null);
    }
  };

  return (
    <div className="space-y-8">
      {/* Node Status & Block Height Telemetry */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-2 shadow-lg">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Raft Consensus Orderer</span>
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          </div>
          <div className="text-xl font-bold text-white font-mono">orderer.example:7050</div>
          <div className="text-[11px] text-slate-500 font-mono">Raft Leader • Channel: ehr-channel</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-2 shadow-lg">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>HospitalOrg Peer & CouchDB</span>
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          </div>
          <div className="text-xl font-bold text-white font-mono">peer0.hospital:7051</div>
          <div className="text-[11px] text-slate-500 font-mono">CouchDB:5984 • CCaaS Active</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-2 shadow-lg">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>PatientOrg Peer & CouchDB</span>
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          </div>
          <div className="text-xl font-bold text-white font-mono">peer0.patient:9051</div>
          <div className="text-[11px] text-slate-500 font-mono">CouchDB:7984 • Endorsement OK</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-2 shadow-lg">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Storage & Relational Index</span>
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          </div>
          <div className="text-xl font-bold text-white font-mono">Postgres 16 + IPFS</div>
          <div className="text-[11px] text-slate-500 font-mono">Kubo :5001 • PG :5432</div>
        </div>
      </div>

      {/* Doctor CA Enrollment & Verification Queue */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl space-y-6">
        <div className="flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="h-9 w-9 rounded-lg bg-purple-600/20 text-purple-400 flex items-center justify-center">
              <Building2 className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white">Hospital CA Enrollment Queue</h3>
              <p className="text-xs text-slate-400">Approve medical licenses to embed verified=true in X.509 cert</p>
            </div>
          </div>

          <button
            onClick={loadDoctors}
            className="flex items-center space-x-1.5 text-xs text-slate-400 hover:text-white"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>
        </div>

        {doctors.length === 0 ? (
          <p className="text-sm text-slate-400 text-center py-8">No doctor identities currently registered.</p>
        ) : (
          <div className="divide-y divide-slate-800">
            {doctors.map((doc) => (
              <div key={doc.enrollmentId} className="py-4 flex items-center justify-between">
                <div>
                  <div className="flex items-center space-x-2">
                    <span className="font-semibold text-white text-sm">{doc.fullName || doc.enrollmentId}</span>
                    <span className="text-xs text-slate-400 font-mono">({doc.enrollmentId})</span>
                  </div>
                  <p className="text-xs text-slate-500 font-mono mt-0.5 truncate max-w-md">
                    RSA SPKI: {(doc.publicKeyPEM || (doc as any).publicKey || (doc as any).public_key || '').substring(0, 48)}...
                  </p>
                </div>

                <div>
                  {doc.isVerified ? (
                    <span className="inline-flex items-center space-x-1 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-950/60 border border-emerald-800 text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Verified Doctor</span>
                    </span>
                  ) : (
                    <button
                      onClick={() => handleVerify(doc.enrollmentId)}
                      disabled={verifying === doc.enrollmentId}
                      className="bg-purple-600 hover:bg-purple-500 text-white px-4 py-1.5 rounded-lg text-xs font-semibold transition disabled:opacity-50"
                    >
                      {verifying === doc.enrollmentId ? 'Verifying...' : 'Verify Doctor'}
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
