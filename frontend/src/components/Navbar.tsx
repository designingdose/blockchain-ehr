'use client';

import React from 'react';
import { UserProfile, UserRole } from '../lib/types';
import { ShieldCheck, User, Stethoscope, Building2, Key, LogIn, LogOut } from 'lucide-react';

interface NavbarProps {
  currentUser: UserProfile | null;
  onOpenEnroll: () => void;
  onOpenLogin: () => void;
  onLogout: () => void;
}

const ROLE_BADGE: Record<UserRole, { label: string; icon: React.ReactNode; classes: string }> = {
  patient: { label: 'Patient Portal', icon: <User className="w-3.5 h-3.5" />, classes: 'bg-blue-600 text-white' },
  doctor: { label: 'Doctor Portal', icon: <Stethoscope className="w-3.5 h-3.5" />, classes: 'bg-emerald-600 text-white' },
  admin: { label: 'Hospital Admin', icon: <Building2 className="w-3.5 h-3.5" />, classes: 'bg-purple-600 text-white' },
};

export const Navbar: React.FC<NavbarProps> = ({ currentUser, onOpenEnroll, onOpenLogin, onLogout }) => {
  const badge = currentUser ? ROLE_BADGE[currentUser.role] : null;

  return (
    <header className="border-b border-slate-800 bg-slate-900/60 backdrop-blur sticky top-0 z-50">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="h-9 w-9 rounded-lg bg-blue-600 flex items-center justify-center text-white font-bold shadow-lg shadow-blue-500/20">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-lg font-bold text-white tracking-tight">Enterprise Fabric EHR</h1>
            <p className="text-xs text-slate-400">Hyperledger Fabric v2.5 • Hybrid Envelope Encrypted</p>
          </div>
        </div>

        {/* The portal is decided by who you are (verified by the server), not by a tab. */}
        {badge && (
          <div className={`hidden sm:flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold shadow ${badge.classes}`}>
            {badge.icon}
            <span>{badge.label}</span>
          </div>
        )}

        <div className="flex items-center space-x-3">
          {currentUser ? (
            <>
              <div className="flex items-center space-x-2 bg-slate-800/60 border border-slate-700 px-3 py-1.5 rounded-lg">
                <div className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                <div className="text-xs">
                  <span className="font-semibold text-slate-200">{currentUser.enrollmentId}</span>
                  <span className="text-slate-500 ml-1.5">({currentUser.mspId})</span>
                </div>
              </div>
              <button
                onClick={onLogout}
                className="flex items-center space-x-1.5 text-slate-300 hover:text-white border border-slate-700 hover:border-slate-500 px-3 py-1.5 rounded-lg text-xs font-semibold transition"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Sign out</span>
              </button>
            </>
          ) : (
            <>
              <button
                onClick={onOpenLogin}
                className="flex items-center space-x-1.5 bg-emerald-600 hover:bg-emerald-500 text-white px-3.5 py-1.5 rounded-lg text-xs font-semibold transition shadow shadow-emerald-600/30"
              >
                <LogIn className="w-3.5 h-3.5" />
                <span>Sign in</span>
              </button>
              <button
                onClick={onOpenEnroll}
                className="flex items-center space-x-1.5 bg-blue-600 hover:bg-blue-500 text-white px-3.5 py-1.5 rounded-lg text-xs font-semibold transition shadow shadow-blue-600/30"
              >
                <Key className="w-3.5 h-3.5" />
                <span>Enroll</span>
              </button>
            </>
          )}
        </div>
      </div>
    </header>
  );
};
