import React, { useState, useEffect, useCallback } from 'react';
import {
  Ban,
  ShieldCheck,
  Check,
  Eye,
  Trash2,
  CheckCircle2,
  RefreshCw,
  ArrowRight,
  Unlock,
  Clock,
} from 'lucide-react';
import { Button } from '@/components/ui/button';

export interface GroupedIncident {
  incident_key: string;
  sample_alert_id: string;
  alert_ids: string[];
  open_alert_ids: string[];
  attack_type: string;
  attack_label: string;
  mitre_id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  risk_score: number;
  confidence: number;
  source_ip: string;
  source_name: string;
  destination_ip: string;
  destination_name: string;
  destination_port: number;
  service_name: string;
  protocol: string;
  actionable_ip: string;
  actionable_label: string;
  is_blocked: boolean;
  hit_count: number;
  open_count: number;
  total_bytes: number;
  status: 'OPEN' | 'RESOLVED';
  description: string;
  remediation_first_step: string;
  last_seen: string;
}

interface PolicyItem {
  id: string;
  ip: string;
  action: 'BLOCKED' | 'TRUSTED';
  reason: string | null;
  org_hint: string;
  firewall_applied: boolean;
}

interface IncidentsPanelProps {
  onInspectAlert: (alertId: string) => void;
  onDataChanged: () => void;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

function formatAlertTime(ts?: string): string {
  if (!ts) return '';
  const normalized = ts.endsWith('Z') || /[+-]\d\d:\d\d$/.test(ts) ? ts : `${ts}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export const IncidentsPanel: React.FC<IncidentsPanelProps> = ({
  onInspectAlert,
  onDataChanged,
}) => {
  const [filter, setFilter] = useState<'OPEN' | 'RESOLVED' | 'ALL'>('OPEN');
  const [incidents, setIncidents] = useState<GroupedIncident[]>([]);
  const [openTotal, setOpenTotal] = useState(0);
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [toast, setToast] = useState<{ type: 'ok' | 'info'; text: string } | null>(null);

  const showToast = (text: string, type: 'ok' | 'info' = 'ok') => {
    setToast({ text, type });
    window.setTimeout(() => setToast(null), 5000);
  };

  const fetchAll = useCallback(async () => {
    setLoading(true);
    try {
      const [incRes, polRes] = await Promise.all([
        fetch(`/api/response/incidents?status=${filter}&limit=40`),
        fetch('/api/response/policies'),
      ]);
      if (incRes.ok) {
        const d = await incRes.json();
        setIncidents(d.incidents || []);
        setOpenTotal(d.open_incidents ?? 0);
      }
      if (polRes.ok) {
        const p = await polRes.json();
        setPolicies(p.policies || []);
      }
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    fetchAll();
    const id = window.setInterval(fetchAll, 4000);
    return () => window.clearInterval(id);
  }, [fetchAll]);

  const handleBlock = async (inc: GroupedIncident) => {
    setBusyKey(inc.incident_key);
    try {
      const res = await fetch('/api/response/block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: inc.actionable_ip,
          reason: `${inc.attack_label} (${inc.hit_count} attempts)`,
          apply_firewall: true,
        }),
      });
      if (res.ok) {
        const d = await res.json();
        showToast(`Blocked ${inc.actionable_ip} (${d.alerts_resolved} alerts cleared). ${d.message}`);
        await fetchAll();
        onDataChanged();
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleTrust = async (inc: GroupedIncident) => {
    setBusyKey(inc.incident_key);
    try {
      const res = await fetch('/api/response/trust', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: inc.actionable_ip,
          reason: `Trusted (${inc.actionable_label})`,
        }),
      });
      if (res.ok) {
        showToast(`Trusted ${inc.actionable_ip} — it won't alert you again.`);
        await fetchAll();
        onDataChanged();
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleResolve = async (inc: GroupedIncident) => {
    setBusyKey(inc.incident_key);
    try {
      const res = await fetch('/api/response/incidents/resolve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          alert_ids: inc.open_alert_ids.length > 0 ? inc.open_alert_ids : inc.alert_ids,
        }),
      });
      if (res.ok) {
        const d = await res.json();
        showToast(`Resolved ${d.resolved_count} grouped alert${d.resolved_count === 1 ? '' : 's'}.`);
        await fetchAll();
        onDataChanged();
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleClearAllOpen = async () => {
    setBusyKey('CLEAR_ALL');
    try {
      const res = await fetch('/api/response/clear-open-alerts', { method: 'POST' });
      if (res.ok) {
        const d = await res.json();
        showToast(`Cleared ${d.resolved_count} open alerts. Fresh slate!`);
        await fetchAll();
        onDataChanged();
      }
    } finally {
      setBusyKey(null);
    }
  };

  const handleRemovePolicy = async (ip: string) => {
    setBusyKey(`pol-${ip}`);
    try {
      const res = await fetch(`/api/response/policy/${encodeURIComponent(ip)}`, { method: 'DELETE' });
      if (res.ok) {
        showToast(`Removed rule for ${ip}.`, 'info');
        await fetchAll();
        onDataChanged();
      }
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white tracking-tight">
            {openTotal > 0 ? `${openTotal} Active Alert${openTotal === 1 ? '' : 's'}` : 'All Clear — Zero Active Alerts'}
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Real-time security alerts grouped by source. See what happened, when it happened, and block or trust in 1 click.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {(['OPEN', 'RESOLVED', 'ALL'] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className={`px-3.5 py-1.5 rounded-full text-xs font-medium transition-colors cursor-pointer ${
                filter === f ? 'bg-white text-slate-950' : 'border border-white/15 text-slate-300 hover:bg-white/10'
              }`}
            >
              {f === 'OPEN' ? 'Open' : f === 'RESOLVED' ? 'Resolved' : 'All'}
            </button>
          ))}

          {openTotal > 0 && (
            <Button
              variant="outline"
              size="sm"
              disabled={busyKey === 'CLEAR_ALL'}
              onClick={handleClearAllOpen}
              className="rounded-full h-8 text-xs border-white/15 text-slate-200 hover:bg-white/10 gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear All
            </Button>
          )}

          <Button
            variant="outline"
            size="icon"
            onClick={fetchAll}
            className="h-8 w-8 rounded-full border-white/15"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </Button>
        </div>
      </div>

      {/* Simple 3-Box Alert Summary */}
      <div className="grid grid-cols-3 gap-4">
        <div className="rounded-2xl border border-white/10 bg-[#0b0d15] px-5 py-4">
          <div className="text-xs text-slate-400">Open Alerts</div>
          <div className={`mt-1 text-2xl font-semibold tabular-nums ${openTotal > 0 ? 'text-rose-300' : 'text-emerald-300'}`}>
            {openTotal}
          </div>
        </div>
        <div className="rounded-2xl border border-white/10 bg-[#0b0d15] px-5 py-4">
          <div className="text-xs text-slate-400">Blocked IPs</div>
          <div className="mt-1 text-2xl font-semibold text-amber-300 tabular-nums">
            {policies.filter((p) => p.action === 'BLOCKED').length}
          </div>
        </div>
        <div className="rounded-2xl border border-white/10 bg-[#0b0d15] px-5 py-4">
          <div className="text-xs text-slate-400">Trusted IPs</div>
          <div className="mt-1 text-2xl font-semibold text-emerald-300 tabular-nums">
            {policies.filter((p) => p.action === 'TRUSTED').length}
          </div>
        </div>
      </div>

      {/* Action Feedback Toast */}
      {toast && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{toast.text}</span>
        </div>
      )}

      {/* Grouped Incident Cards */}
      {incidents.length > 0 ? (
        <div className="space-y-3">
          {incidents.map((inc) => {
            const busy = busyKey === inc.incident_key;
            return (
              <div
                key={inc.incident_key}
                className="rounded-2xl border border-white/10 bg-[#0b0d15] p-5 hover:border-white/20 transition-colors space-y-4"
              >
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                          inc.severity === 'CRITICAL'
                            ? 'bg-rose-500/20 text-rose-300'
                            : inc.severity === 'HIGH'
                            ? 'bg-orange-500/20 text-orange-300'
                            : 'bg-amber-500/20 text-amber-300'
                        }`}
                      >
                        {inc.severity}
                      </span>
                      <h3 className="text-base font-semibold text-white">{inc.attack_label}</h3>
                      <span className="px-2 py-0.5 rounded-full bg-white/10 text-[11px] text-slate-300 font-mono">
                        {inc.hit_count} {inc.hit_count === 1 ? 'event' : 'events'}
                      </span>
                      {inc.mitre_id && inc.mitre_id !== 'NONE' && (
                        <span className="text-[11px] font-mono text-sky-300">{inc.mitre_id}</span>
                      )}
                      {inc.is_blocked && (
                        <span className="px-2 py-0.5 rounded-full bg-rose-500/20 border border-rose-500/40 text-[10px] font-semibold text-rose-200">
                          BLOCKED
                        </span>
                      )}
                      {inc.last_seen && (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-white/5 border border-white/10 text-[11px] font-mono text-slate-300">
                          <Clock className="w-3 h-3 text-slate-400" />
                          {formatAlertTime(inc.last_seen)}
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-300">
                      <span className="font-medium text-white">{inc.source_name}</span>
                      <span className="font-mono text-slate-400">({inc.source_ip})</span>
                      <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
                      <span className="font-medium text-white">{inc.destination_name}</span>
                      <span className="font-mono text-slate-400">
                        ({inc.destination_ip} · {inc.service_name})
                      </span>
                      <span className="text-slate-500">· {formatBytes(inc.total_bytes)}</span>
                    </div>

                    <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">
                      {inc.description}
                    </p>
                  </div>

                  {/* 1-Click Real Actions */}
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    {!inc.is_blocked && (
                      <Button
                        variant="destructive"
                        size="sm"
                        disabled={busy}
                        onClick={() => handleBlock(inc)}
                        className="rounded-full h-8 px-3.5 text-xs gap-1.5 bg-rose-600 hover:bg-rose-500"
                      >
                        <Ban className="w-3.5 h-3.5" />
                        Block {inc.actionable_ip}
                      </Button>
                    )}

                    <Button
                      variant="outline"
                      size="sm"
                      disabled={busy}
                      onClick={() => handleTrust(inc)}
                      className="rounded-full h-8 px-3.5 text-xs gap-1.5 border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      Trust (Safe)
                    </Button>

                    {inc.status === 'OPEN' && (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => handleResolve(inc)}
                        className="rounded-full h-8 px-3.5 text-xs gap-1.5 border-white/15 text-slate-200 hover:bg-white/10"
                      >
                        <Check className="w-3.5 h-3.5" />
                        Resolve
                      </Button>
                    )}

                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => onInspectAlert(inc.sample_alert_id)}
                      className="rounded-full h-8 px-3 text-xs gap-1.5 text-indigo-300 hover:text-indigo-200 hover:bg-indigo-500/10"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      Why?
                    </Button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="rounded-2xl border border-white/10 bg-[#0b0d15] py-16 text-center space-y-2">
          <CheckCircle2 className="w-9 h-9 text-emerald-400 mx-auto" />
          <p className="text-base font-medium text-white">No {filter === 'OPEN' ? 'open ' : ''}threats right now</p>
          <p className="text-xs text-slate-400">
            Your network is quiet. Go to <strong>Test Attacks</strong> if you want to test how the AI catches and blocks attacks.
          </p>
        </div>
      )}

      {/* Active Blocked & Trusted IP Rules */}
      {policies.length > 0 && (
        <div className="rounded-2xl border border-white/10 bg-[#0b0d15] p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-white">Your Active IP Rules ({policies.length})</h3>
              <p className="text-xs text-slate-400">IPs you have blocked or marked as trusted.</p>
            </div>
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            {policies.map((p) => (
              <div
                key={p.id}
                className="flex items-center justify-between gap-3 rounded-xl border border-white/10 bg-black/40 px-3.5 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span
                      className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                        p.action === 'BLOCKED'
                          ? 'bg-rose-500/20 text-rose-300'
                          : 'bg-emerald-500/20 text-emerald-300'
                      }`}
                    >
                      {p.action}
                    </span>
                    <span className="font-mono text-white font-medium">{p.ip}</span>
                    {p.firewall_applied && (
                      <span className="text-[10px] text-amber-300">Firewall Active</span>
                    )}
                  </div>
                  <div className="text-[11px] text-slate-400 truncate mt-0.5">
                    {p.org_hint} {p.reason ? `· ${p.reason}` : ''}
                  </div>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={busyKey === `pol-${p.ip}`}
                  onClick={() => handleRemovePolicy(p.ip)}
                  className="h-7 px-2.5 text-[11px] text-slate-300 hover:text-white gap-1 shrink-0"
                >
                  <Unlock className="w-3 h-3" />
                  Remove
                </Button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

export default IncidentsPanel;
