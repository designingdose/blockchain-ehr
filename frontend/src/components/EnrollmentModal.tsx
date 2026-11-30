'use client';

import React, { useState } from 'react';
import { UserRole, UserProfile } from '../lib/types';
import { WebCryptoService } from '../lib/crypto/webCrypto';
import { KeyStore } from '../lib/crypto/keyStore';
import { ApiClient } from '../lib/api';
import { Session } from '../lib/session';
import { Key, Shield, CheckCircle2, Loader2, X, AlertTriangle } from 'lucide-react';

interface EnrollmentModalProps {
  isOpen: boolean;
  onClose: () => void;
  defaultRole: UserRole;
  onSuccess: (user: UserProfile) => void;
}

export const EnrollmentModal: React.FC<EnrollmentModalProps> = ({
  isOpen,
  onClose,
  defaultRole,
  onSuccess,
}) => {
  const [enrollmentId, setEnrollmentId] = useState('');
  const [fullName, setFullName] = useState('');
  const [role, setRole] = useState<UserRole>(defaultRole);
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [loading, setLoading] = useState(false);
  const [stepMessage, setStepMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!enrollmentId) return;

    try {
      setLoading(true);
      setError(null);

      // Fail early if this browser cannot store keys; otherwise the server would hold an identity nobody can use.
      await KeyStore.listSignInIdentities();

      setStepMessage('1. Generating your encryption key (RSA-2048-OAEP) and login key (ECDSA P-256) in this browser...');
      const rsaKeyPair = await WebCryptoService.generateRSAKeyPair();
      const signingKeyPair = await WebCryptoService.generateSigningKeyPair();

      setStepMessage('2. Exporting public keys (the private keys never leave this browser)...');
      const publicKeyPEM = await WebCryptoService.exportPublicKeyPEM(rsaKeyPair.publicKey);
      const signingPublicKeyPEM = await WebCryptoService.exportPublicKeyPEM(signingKeyPair.publicKey);

      setStepMessage('3. Registering identity with Fabric CA & embedding X.509 attributes...');
      await ApiClient.enroll({
        enrollmentId,
        role,
        publicKeyPEM,
        signingPublicKeyPEM,
        fullName: fullName || enrollmentId,
        bootstrapToken: role === 'admin' ? bootstrapToken : undefined,
      });

      // Keys are stored only now that the server accepted the enrollment, so a rejected or duplicate
      // enrollment can never overwrite keys that protect existing records.
      setStepMessage('4. Saving keys in this browser (IndexedDB)...');
      await KeyStore.saveIdentity(enrollmentId, {
        privateKey: rsaKeyPair.privateKey,
        signingPrivateKey: signingKeyPair.privateKey,
      });

      setStepMessage('5. Signing in with your new login key...');
      const user = await Session.login(enrollmentId);

      setStepMessage('Identity enrolled and signed in!');
      setTimeout(() => {
        onSuccess(user);
        onClose();
      }, 400);
    } catch (err: any) {
      setError(err.message || 'Enrollment failed');
      setStepMessage(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full p-6 relative shadow-2xl">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 text-slate-400 hover:text-white"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="flex items-center space-x-3 mb-5">
          <div className="h-10 w-10 rounded-xl bg-blue-600/20 text-blue-400 flex items-center justify-center">
            <Key className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white">Enroll Fabric CA Identity</h2>
            <p className="text-xs text-slate-400">Creates your browser-held keys & requests an X.509 cert</p>
          </div>
        </div>

        <form onSubmit={handleEnroll} className="space-y-4">
          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">Identity Role</label>
            <div className="grid grid-cols-3 gap-2">
              {(['patient', 'doctor', 'admin'] as UserRole[]).map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => setRole(r)}
                  className={`py-2 text-xs font-semibold rounded-lg capitalize border transition ${
                    role === r
                      ? 'border-blue-500 bg-blue-600/20 text-blue-300'
                      : 'border-slate-800 bg-slate-800/40 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  {r}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">Enrollment ID</label>
            <input
              type="text"
              required
              pattern="[A-Za-z0-9_.:@\-]{1,128}"
              title="Letters, digits and _ . : @ - only"
              placeholder={role === 'doctor' ? 'doctor_101' : 'patient_alice'}
              value={enrollmentId}
              onChange={(e) => setEnrollmentId(e.target.value.trim())}
              className="w-full bg-slate-800/60 border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">Full Name</label>
            <input
              type="text"
              placeholder="e.g. Dr. Alice Smith"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full bg-slate-800/60 border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
            />
          </div>

          {role === 'admin' && (
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">Admin bootstrap token</label>
              <input
                type="password"
                required
                autoComplete="off"
                placeholder="Issued by your system operator"
                value={bootstrapToken}
                onChange={(e) => setBootstrapToken(e.target.value)}
                className="w-full bg-slate-800/60 border border-slate-700 rounded-lg px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>
          )}

          <div className="bg-blue-950/40 border border-blue-900/60 rounded-xl p-3 text-xs text-blue-300/80 space-y-1">
            <div className="flex items-center space-x-1 font-semibold text-blue-200">
              <Shield className="w-3.5 h-3.5" />
              <span>Your keys stay in this browser</span>
            </div>
            <p>
              Your file-encryption key and your login key are generated here and kept in IndexedDB. The login key
              cannot be exported at all. You sign in by signing a one-time challenge; no password exists. Sign in
              again on this same browser to use your records.
            </p>
          </div>

          {stepMessage && (
            <div className="flex items-center space-x-2 text-xs text-emerald-400 bg-emerald-950/40 border border-emerald-900/60 rounded-lg p-2.5">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{stepMessage}</span>
            </div>
          )}

          {error && (
            <div role="alert" className="flex items-start space-x-2 text-xs text-red-300 bg-red-950/40 border border-red-900/60 rounded-lg p-2.5">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full bg-blue-600 hover:bg-blue-500 text-white font-semibold py-2.5 rounded-lg text-sm transition flex items-center justify-center space-x-2 shadow-lg shadow-blue-600/30 disabled:opacity-50"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Enrolling Identity...</span>
              </>
            ) : (
              <span>Enroll & Generate Keys</span>
            )}
          </button>
        </form>
      </div>
    </div>
  );
};
