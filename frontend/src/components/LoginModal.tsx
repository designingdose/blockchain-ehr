'use client';

import React, { useEffect, useState } from 'react';
import { UserProfile } from '../lib/types';
import { KeyStore } from '../lib/crypto/keyStore';
import { Session } from '../lib/session';
import { LogIn, Loader2, X, AlertTriangle, Fingerprint } from 'lucide-react';

interface LoginModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (user: UserProfile) => void;
}

export const LoginModal: React.FC<LoginModalProps> = ({ isOpen, onClose, onSuccess }) => {
  const [identities, setIdentities] = useState<string[]>([]);
  const [enrollmentId, setEnrollmentId] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setError(null);
    KeyStore.listSignInIdentities()
      .then((ids) => {
        setIdentities(ids);
        const last = Session.lastIdentity();
        setEnrollmentId(last && ids.includes(last) ? last : ids[0] || '');
      })
      .catch(() => setIdentities([]));
  }, [isOpen]);

  if (!isOpen) return null;

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!enrollmentId) return;
    try {
      setLoading(true);
      setError(null);
      const user = await Session.login(enrollmentId);
      onSuccess(user);
      onClose();
    } catch (err: any) {
      setError(err.message || 'Sign-in failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-md w-full p-6 relative shadow-2xl">
        <button onClick={onClose} className="absolute top-4 right-4 text-slate-400 hover:text-white">
          <X className="w-5 h-5" />
        </button>

        <div className="flex items-center space-x-3 mb-5">
          <div className="h-10 w-10 rounded-xl bg-emerald-600/20 text-emerald-400 flex items-center justify-center">
            <Fingerprint className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white">Sign in</h2>
            <p className="text-xs text-slate-400">Your browser signs a one-time challenge. No password.</p>
          </div>
        </div>

        <form onSubmit={handleLogin} className="space-y-4">
          {identities.length > 0 ? (
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">Identities on this device</label>
              <div className="space-y-2">
                {identities.map((id) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setEnrollmentId(id)}
                    className={`w-full text-left px-3.5 py-2 rounded-lg border text-sm transition ${
                      enrollmentId === id
                        ? 'border-emerald-500 bg-emerald-600/20 text-emerald-200'
                        : 'border-slate-800 bg-slate-800/40 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    {id}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-400 bg-slate-800/50 border border-slate-700 rounded-lg p-3">
              No login keys found in this browser. Enroll a new identity, or open this page in the browser where you
              enrolled.
            </p>
          )}

          {error && (
            <div role="alert" className="flex items-start space-x-2 text-xs text-red-300 bg-red-950/40 border border-red-900/60 rounded-lg p-2.5">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading || !enrollmentId}
            className="w-full bg-emerald-600 hover:bg-emerald-500 text-white font-semibold py-2.5 rounded-lg text-sm transition flex items-center justify-center space-x-2 shadow-lg shadow-emerald-600/30 disabled:opacity-50"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Signing challenge...</span>
              </>
            ) : (
              <>
                <LogIn className="w-4 h-4" />
                <span>Sign in{enrollmentId ? ` as ${enrollmentId}` : ''}</span>
              </>
            )}
          </button>
        </form>
      </div>
    </div>
  );
};
