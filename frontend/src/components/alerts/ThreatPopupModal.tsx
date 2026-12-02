import React, { useEffect, useState } from 'react';
import {
  ShieldAlert,
  X,
  Ban,
  ShieldCheck,
  Clock,
  ArrowRight,
  Cpu,
  Activity,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import type { GroupedIncident } from '@/components/threats/IncidentsPanel';

interface ThreatPopupModalProps {
  incident: GroupedIncident;
  onClose: () => void;
  onActionDone: () => void;
}

function formatLocalTime(ts?: string | null): string {
  if (!ts) return '';
  const normalized = ts.endsWith('Z') || /[+-]\d\d:\d\d$/.test(ts) ? ts : `${ts}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

export const ThreatPopupModal: React.FC<ThreatPopupModalProps> = ({
  incident,
  onClose,
  onActionDone,
}) => {
  const [evidence, setEvidence] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<'block' | 'trust' | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    fetch(`/api/alerts/${encodeURIComponent(incident.sample_alert_id)}/evidence`)
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (alive) setEvidence(d);
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [incident.sample_alert_id]);

  const handleBlock = async () => {
    setBusy('block');
    try {
      const res = await fetch('/api/response/block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: incident.actionable_ip,
          reason: `Blocked from Live Threat Popup: ${incident.attack_label}`,
          apply_firewall: true,
        }),
      });
      if (res.ok) {
        setStatusMsg(`Blocked ${incident.actionable_ip} via Windows Firewall.`);
        onActionDone();
        window.setTimeout(onClose, 1200);
      }
    } finally {
      setBusy(null);
    }
  };

  const handleTrust = async () => {
    setBusy('trust');
    try {
      const res = await fetch('/api/response/trust', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: incident.actionable_ip,
          reason: `Marked safe from Live Threat Popup`,
        }),
      });
      if (res.ok) {
        setStatusMsg(`Marked ${incident.actionable_ip} as trusted (safe).`);
        onActionDone();
        window.setTimeout(onClose, 1200);
      }
    } finally {
      setBusy(null);
    }
  };

  const drivers: Array<{ feature?: string; label?: string; reason?: string; value?: any; z_score?: number }> =
    evidence?.ai_explanation?.top_drivers ||
    evidence?.threat_intel?.feature_attributions ||
    evidence?.feature_attributions ||
    [];

  const remediationSteps: string[] =
    evidence?.threat_intel?.remediation_steps ||
    evidence?.remediation_steps ||
    (incident.remediation_first_step ? [incident.remediation_first_step] : []);

  const flow = evidence?.event || evidence?.flow || null;
  const sevClass =
    incident.severity === 'CRITICAL'
      ? 'bg-rose-500/20 text-rose-200 border-rose-500/40'
      : incident.severity === 'HIGH'
      ? 'bg-orange-500/20 text-orange-200 border-orange-500/40'
      : 'bg-amber-500/20 text-amber-200 border-amber-500/40';

  return (
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Live Threat Alert"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-3xl border border-rose-500/40 bg-[#0b0d15] shadow-[0_0_60px_rgba(244,63,94,0.28)]"
      >
        {/* Top Alert Banner */}
        <div className="flex items-start justify-between gap-4 border-b border-white/10 bg-gradient-to-r from-rose-500/15 via-orange-500/10 to-transparent px-6 py-5">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-rose-500/40 bg-rose-500/20 text-rose-300">
              <ShieldAlert className="h-6 w-6 animate-pulse" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[11px] font-mono uppercase tracking-wider text-rose-300 font-semibold">
                  Live Threat Detected
                </span>
                <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${sevClass}`}>
                  {incident.severity} · Risk {incident.risk_score}/100
                </span>
                {incident.last_seen && (
                  <span className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-300">
                    <Clock className="w-3 h-3 text-slate-400" />
                    {formatLocalTime(incident.last_seen)}
                  </span>
                )}
              </div>
              <h2 className="mt-1 text-xl font-bold text-white">{incident.attack_label}</h2>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close alert popup"
            className="rounded-full p-1.5 text-slate-400 hover:bg-white/10 hover:text-white transition-colors cursor-pointer"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="space-y-5 p-6">
          {statusMsg && (
            <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/15 px-4 py-3 text-xs text-emerald-200">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
              <span>{statusMsg}</span>
            </div>
          )}

          {/* 1. WHAT HAPPENED */}
          <div className="rounded-2xl border border-white/10 bg-black/40 p-4 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <AlertTriangle className="h-3.5 w-3.5 text-amber-300" />
              <span>1. What Happened</span>
            </div>
            <p className="text-sm text-slate-200 leading-relaxed">{incident.description}</p>
            <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
              <span className="rounded-lg bg-white/5 border border-white/10 px-2.5 py-1 font-mono text-white">
                From: {incident.source_name} ({incident.source_ip})
              </span>
              <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
              <span className="rounded-lg bg-white/5 border border-white/10 px-2.5 py-1 font-mono text-white">
                To: {incident.destination_ip}:{incident.destination_port} ({incident.service_name})
              </span>
            </div>
          </div>

          {/* 2. WHY THE AI FLAGGED THIS */}
          <div className="rounded-2xl border border-indigo-400/20 bg-indigo-500/5 p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-200">
                <Cpu className="h-3.5 w-3.5 text-indigo-300" />
                <span>2. Why the AI Flagged This</span>
              </div>
              {incident.mitre_id && incident.mitre_id !== 'NONE' && (
                <span className="text-[11px] font-mono text-sky-300">MITRE {incident.mitre_id}</span>
              )}
            </div>

            {loading ? (
              <p className="text-xs text-slate-400">Loading detailed AI breakdown...</p>
            ) : drivers.length > 0 ? (
              <div className="space-y-2">
                {drivers.slice(0, 4).map((d, idx) => (
                  <div key={idx} className="rounded-xl border border-white/5 bg-black/40 px-3 py-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">{d.label || d.feature || 'Behavioral Signal'}</span>
                      {d.value !== undefined && (
                        <span className="font-mono text-indigo-300">{String(d.value)}</span>
                      )}
                    </div>
                    {d.reason && <p className="mt-0.5 text-slate-400">{d.reason}</p>}
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-300 leading-relaxed">
                The AI detected abnormal traffic behavior from <span className="font-mono text-white">{incident.source_ip}</span> ({incident.hit_count} {incident.hit_count === 1 ? 'event' : 'events'}, {formatBytes(incident.total_bytes)}) that deviated sharply from your normal baseline.
              </p>
            )}
          </div>

          {/* 3. HOW IT HAPPENED (TECHNICAL DETAILS) */}
          <div className="rounded-2xl border border-white/10 bg-black/40 p-4 space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <Activity className="h-3.5 w-3.5 text-cyan-300" />
              <span>3. How It Happened (Traffic Details)</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
              <div className="rounded-xl bg-white/[0.03] border border-white/5 p-2.5">
                <div className="text-[10px] text-slate-500">Protocol</div>
                <div className="font-mono text-white mt-0.5">{incident.protocol || 'TCP'}</div>
              </div>
              <div className="rounded-xl bg-white/[0.03] border border-white/5 p-2.5">
                <div className="text-[10px] text-slate-500">Target Port</div>
                <div className="font-mono text-white mt-0.5">{incident.destination_port}</div>
              </div>
              <div className="rounded-xl bg-white/[0.03] border border-white/5 p-2.5">
                <div className="text-[10px] text-slate-500">Total Hits</div>
                <div className="font-mono text-white mt-0.5">{incident.hit_count}</div>
              </div>
              <div className="rounded-xl bg-white/[0.03] border border-white/5 p-2.5">
                <div className="text-[10px] text-slate-500">Data Sent</div>
                <div className="font-mono text-white mt-0.5">
                  {formatBytes(flow?.byte_count ?? incident.total_bytes)}
                </div>
              </div>
            </div>
          </div>

          {/* 4. RECOMMENDED NEXT STEPS */}
          {remediationSteps.length > 0 && (
            <div className="rounded-2xl border border-emerald-400/20 bg-emerald-500/5 p-4 space-y-1.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-emerald-200">
                4. Recommended Next Steps
              </div>
              <ul className="list-disc pl-4 space-y-1 text-xs text-slate-300">
                {remediationSteps.slice(0, 3).map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2 border-t border-white/10">
            <Button
              variant="outline"
              size="sm"
              disabled={busy !== null}
              onClick={handleTrust}
              className="rounded-full h-9 px-4 text-xs gap-1.5 border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {busy === 'trust' ? 'Trusting...' : 'Mark Safe (Trust)'}
            </Button>

            {!incident.is_blocked && (
              <Button
                variant="destructive"
                size="sm"
                disabled={busy !== null}
                onClick={handleBlock}
                className="rounded-full h-9 px-5 text-xs gap-1.5 bg-rose-600 hover:bg-rose-500"
              >
                <Ban className="h-3.5 w-3.5" />
                {busy === 'block' ? 'Blocking...' : `Block ${incident.actionable_ip}`}
              </Button>
            )}

            <Button
              variant="outline"
              size="sm"
              onClick={onClose}
              className="rounded-full h-9 px-4 text-xs border-white/15 text-slate-300 hover:bg-white/10"
            >
              Dismiss
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ThreatPopupModal;
