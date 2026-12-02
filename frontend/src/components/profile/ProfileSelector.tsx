import React, { useState, useEffect } from 'react';
import { ArrowRight, ArrowLeft, User, Lock, ShieldCheck, Wifi } from 'lucide-react';
import { GlowCard } from '@/components/ui/interactive-tech-stack-bento-grid-with-hover-effects';

export interface UserProfile {
  id: 'analyst';
  name: string;
  roleTitle: string;
  tagline: string;
  accent: 'cyan' | 'indigo' | 'amber';
  defaultTab: 'dashboard' | 'traffic' | 'wifi' | 'alerts';
  defaultSubTab?: 'incidents' | 'demo';
  highlights: string[];
}

// Single profile: everyone signs in with their own ID + password and lands on the dashboard.
export const PROFILES: UserProfile[] = [
  {
    id: 'analyst',
    name: 'Security Analyst',
    roleTitle: 'NEXUS-NDR Console',
    tagline: 'Full network monitoring and threat response.',
    accent: 'indigo',
    defaultTab: 'dashboard',
    highlights: [],
  },
];

interface ProfileSelectorProps {
  initialDisplayName?: string;
  onSelectProfile: (profile: UserProfile, displayName: string) => void;
  onBack?: () => void;
}

export const ProfileSelector: React.FC<ProfileSelectorProps> = ({
  initialDisplayName = '',
  onSelectProfile,
  onBack,
}) => {
  const [userId, setUserId] = useState(initialDisplayName);
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [networkInfo, setNetworkInfo] = useState<{
    wifi_name?: string;
    local_ip?: string;
    subnet?: string;
    total_devices?: number;
  } | null>(null);

  useEffect(() => {
    let alive = true;
    fetch('/api/live/wifi-devices?probe=false')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (alive && d) setNetworkInfo(d);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!userId.trim() || !password) {
      setError('Please enter your ID and password.');
      return;
    }
    onSelectProfile(PROFILES[0], userId.trim());
  };

  return (
    <div
      className="min-h-screen bg-[#0a1118] text-[#e8eef1] relative overflow-hidden flex flex-col px-6 py-10"
      style={{
        fontFamily: "'Urbanist','Avenir Next','Segoe UI Variable Display','Segoe UI',ui-sans-serif,system-ui,sans-serif",
        backgroundImage:
          "radial-gradient(60vmax circle at 10% 10%, rgba(60,130,200,0.30), transparent 60%), radial-gradient(65vmax circle at 90% 90%, rgba(40,160,170,0.22), transparent 60%), radial-gradient(45vmax circle at 85% 15%, rgba(90,140,210,0.16), transparent 60%)",
      }}
    >
      <div className="relative z-10 mx-auto w-full max-w-md flex items-center justify-between">
        {onBack ? (
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-2 text-xs font-mono text-slate-400 hover:text-white transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back</span>
          </button>
        ) : (
          <div />
        )}
        <span className="text-xs font-mono uppercase tracking-[0.22em] text-slate-400">Sign in</span>
      </div>

      <div className="relative z-10 mx-auto w-full max-w-md my-auto py-8">
        <GlowCard accent="indigo">
          <form onSubmit={submit} className="space-y-6">
            <div className="text-center space-y-2">
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-white/15 bg-black/50">
                <ShieldCheck className="w-6 h-6 text-indigo-300" />
              </div>
              <h1 className="text-3xl font-bold text-white">NEXUS-NDR</h1>
              <p className="text-sm text-slate-400">Enter your ID and password to open the dashboard.</p>
            </div>

            {/* Connected Network Status Banner */}
            <div className="flex items-center gap-3 rounded-xl border border-emerald-400/25 bg-emerald-500/10 px-4 py-3 text-xs">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-emerald-500/20 text-emerald-300">
                <Wifi className="w-4 h-4" />
              </div>
              <div className="min-w-0 flex-1">
                <div className="text-[10px] font-mono uppercase tracking-wider text-emerald-300">
                  Connected Network
                </div>
                <div className="truncate text-sm font-semibold text-white">
                  {networkInfo?.wifi_name || 'Detecting network...'}
                </div>
                {networkInfo?.local_ip && (
                  <div className="truncate font-mono text-[11px] text-slate-300">
                    IP: {networkInfo.local_ip}
                    {typeof networkInfo.total_devices === 'number' ? ` · ${networkInfo.total_devices} devices` : ''}
                  </div>
                )}
              </div>
            </div>

            <label className="flex items-center gap-3 rounded-xl border border-white/15 bg-black/40 px-4 py-3">
              <User className="w-4 h-4 text-indigo-300" />
              <input
                type="text"
                value={userId}
                onChange={(e) => {
                  setUserId(e.target.value);
                  setError('');
                }}
                placeholder="User ID"
                autoFocus
                className="w-full bg-transparent text-white text-sm focus:outline-none"
              />
            </label>

            <label className="flex items-center gap-3 rounded-xl border border-white/15 bg-black/40 px-4 py-3">
              <Lock className="w-4 h-4 text-indigo-300" />
              <input
                type="password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setError('');
                }}
                placeholder="Password"
                className="w-full bg-transparent text-white text-sm focus:outline-none"
              />
            </label>

            {error && <p className="text-xs text-rose-400 text-center">{error}</p>}

            <button
              type="submit"
              className="group w-full inline-flex items-center justify-center gap-2 rounded-full bg-white text-slate-950 py-3 text-sm font-semibold hover:bg-indigo-50 transition-all cursor-pointer"
            >
              <span>Enter Dashboard</span>
              <ArrowRight className="w-4 h-4 transition-transform group-hover:translate-x-1" />
            </button>
          </form>
        </GlowCard>
      </div>
    </div>
  );
};

export default ProfileSelector;
