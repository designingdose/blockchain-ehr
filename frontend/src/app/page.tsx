'use client';

import React, { useEffect, useState } from 'react';
import dynamic from 'next/dynamic';
import { UserProfile } from '../lib/types';
import { Session } from '../lib/session';
import { Navbar } from '../components/Navbar';
import { AuditHistoryModal } from '../components/AuditHistoryModal';
// Dynamically import all portal components with ssr:false to prevent SSR crashes
// from browser-only APIs: window.crypto.subtle, indexedDB, window.btoa
const LoginModal = dynamic(
  () => import('../components/LoginModal').then((m) => m.LoginModal),
  { ssr: false }
);
const EnrollmentModal = dynamic(
  () => import('../components/EnrollmentModal').then((m) => m.EnrollmentModal),
  { ssr: false }
);
const PatientPortal = dynamic(
  () => import('../components/patient/PatientPortal').then((m) => m.PatientPortal),
  { ssr: false }
);
const DoctorPortal = dynamic(
  () => import('../components/doctor/DoctorPortal').then((m) => m.DoctorPortal),
  { ssr: false }
);
const AdminPortal = dynamic(
  () => import('../components/admin/AdminPortal').then((m) => m.AdminPortal),
  { ssr: false }
);

export default function DashboardPage() {
  // The signed-in user is whatever the session says; the server (not a tab) decides the role.
  const [currentUser, setCurrentUser] = useState<UserProfile | null>(null);
  const [isEnrollOpen, setIsEnrollOpen] = useState(false);
  const [isLoginOpen, setIsLoginOpen] = useState(false);
  const [auditRecordId, setAuditRecordId] = useState<string | null>(null);

  // Follows sign-in, silent token refresh (e.g. after an admin verifies a doctor) and sign-out/expiry.
  useEffect(() => Session.onChange(setCurrentUser), []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <Navbar
        currentUser={currentUser}
        onOpenEnroll={() => setIsEnrollOpen(true)}
        onOpenLogin={() => setIsLoginOpen(true)}
        onLogout={() => {
          setAuditRecordId(null);
          Session.logout();
        }}
      />

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {!currentUser ? (
          <div className="bg-slate-900 border border-slate-800 rounded-3xl p-10 text-center max-w-2xl mx-auto shadow-2xl my-12 space-y-6">
            <div className="h-14 w-14 rounded-2xl bg-blue-600/20 text-blue-400 mx-auto flex items-center justify-center font-bold text-2xl shadow-inner">
              ⚡
            </div>
            <div className="space-y-2">
              <h2 className="text-2xl font-bold text-white tracking-tight">Enterprise Hyperledger Fabric EHR</h2>
              <p className="text-sm text-slate-400 max-w-md mx-auto">
                Decentralized patient consent, Attribute-Based Access Control, client-side envelope encryption, and verifiable IPFS storage.
              </p>
            </div>
            <div className="flex items-center justify-center gap-3">
              <button
                onClick={() => setIsLoginOpen(true)}
                className="bg-emerald-600 hover:bg-emerald-500 text-white font-semibold px-6 py-3 rounded-xl text-sm transition shadow-lg shadow-emerald-600/30"
              >
                Sign in
              </button>
              <button
                onClick={() => setIsEnrollOpen(true)}
                className="bg-blue-600 hover:bg-blue-500 text-white font-semibold px-6 py-3 rounded-xl text-sm transition shadow-lg shadow-blue-600/30"
              >
                Enroll Identity with Fabric CA
              </button>
            </div>
          </div>
        ) : (
          <>
            {currentUser.role === 'patient' && (
              <PatientPortal
                currentUser={currentUser}
                onViewHistory={(id) => setAuditRecordId(id)}
              />
            )}

            {currentUser.role === 'doctor' && (
              <DoctorPortal
                currentUser={currentUser}
                onViewHistory={(id) => setAuditRecordId(id)}
              />
            )}

            {currentUser.role === 'admin' && (
              <AdminPortal currentUser={currentUser} />
            )}
          </>
        )}
      </main>

      <LoginModal
        isOpen={isLoginOpen}
        onClose={() => setIsLoginOpen(false)}
        onSuccess={setCurrentUser}
      />

      <EnrollmentModal
        isOpen={isEnrollOpen}
        onClose={() => setIsEnrollOpen(false)}
        defaultRole="patient"
        onSuccess={setCurrentUser}
      />

      <AuditHistoryModal
        recordId={auditRecordId}
        onClose={() => setAuditRecordId(null)}
      />
    </div>
  );
}
