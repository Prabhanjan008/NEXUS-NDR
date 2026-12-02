import React, { useState, useEffect, useCallback } from 'react';
import { X, ArrowRight, ShieldAlert, Check, RefreshCw } from 'lucide-react';

export interface FeatureAttribution {
  feature: string;
  label: string;
  value: number;
  baseline_median: number;
  unit: string;
  deviation_sigma: number;
  direction: string;
  reason: string;
  impact_pct: number;
}

export interface AlertEvidenceData {
  alert_id: string;
  event_id: string;
  timestamp: string;
  severity: 'MEDIUM' | 'HIGH' | 'CRITICAL';
  status: 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED';
  source_ip: string;
  source_port: number;
  destination_ip: string;
  destination_port: number;
  protocol: string;
  packet_count: number;
  byte_count: number;
  duration: number;
  anomaly_score: number;
  threshold: number;
  attack_label?: string;
  attack_type?: string;
  mitre_id?: string;
  mitre_tactic?: string;
  confidence?: number;
  risk_score?: number;
  threat_narrative?: string;
  objective_explanation?: string;
  remediation_steps?: string[];
  feature_attributions?: FeatureAttribution[];
  ip_intel?: {
    source?: { org_hint: string; reputation: string };
    destination?: { org_hint: string; reputation: string };
    destination_service?: { service: string };
  };
}

interface AlertInvestigationPanelProps {
  alertId: string | null;
  initialAlert?: any;
  onClose: () => void;
  onAlertUpdated: () => void;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

export const AlertInvestigationPanel: React.FC<AlertInvestigationPanelProps> = ({
  alertId,
  onClose,
  onAlertUpdated,
}) => {
  const [evidence, setEvidence] = useState<AlertEvidenceData | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const loadEvidence = useCallback(async () => {
    if (!alertId) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/alerts/${alertId}/evidence`);
      if (res.ok) setEvidence(await res.json());
    } finally {
      setLoading(false);
    }
  }, [alertId]);

  useEffect(() => {
    loadEvidence();
  }, [loadEvidence]);

  const handleAction = async (action: 'resolve' | 'reopen') => {
    if (!evidence) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/alerts/${evidence.alert_id}/${action}`, { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        setEvidence((prev) => (prev ? { ...prev, status: data.status } : null));
        onAlertUpdated();
      }
    } finally {
      setBusy(false);
    }
  };

  if (!alertId) return null;

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl max-h-[90vh] overflow-y-auto rounded-2xl border border-white/15 bg-[#0b0d15] text-slate-200 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between border-b border-white/10 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-rose-400" />
            <h3 className="text-base font-semibold text-white">
              {evidence?.attack_label || 'Threat Details'}
            </h3>
            {evidence?.mitre_id && evidence.mitre_id !== 'NONE' && (
              <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-300 border border-sky-500/30">
                {evidence.mitre_id}
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:bg-white/10 hover:text-white transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {loading || !evidence ? (
          <div className="p-10 flex items-center justify-center gap-2 text-sm text-slate-400">
            <RefreshCw className="w-4 h-4 animate-spin" />
            Loading threat details...
          </div>
        ) : (
          <div className="p-6 space-y-6">
            {/* 1. What happened? */}
            <div className="space-y-3">
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
                1. What happened
              </div>
              <p className="text-sm text-slate-200 leading-relaxed">
                {evidence.threat_narrative || evidence.objective_explanation}
              </p>

              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/10 bg-black/40 p-3.5 text-xs font-mono">
                <div className="flex items-center gap-2">
                  <span className="text-white font-semibold">{evidence.source_ip}</span>
                  <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
                  <span className="text-white font-semibold">
                    {evidence.destination_ip}:{evidence.destination_port}
                  </span>
                </div>
                <span className="text-slate-400">
                  {evidence.protocol} · {formatBytes(evidence.byte_count)} · {evidence.packet_count} pkts
                </span>
              </div>

              <div className="grid grid-cols-3 gap-3 text-center">
                <div className="rounded-xl border border-white/10 bg-black/30 p-3">
                  <div className="text-[11px] text-slate-400">Risk Score</div>
                  <div className="text-lg font-semibold text-rose-300 mt-0.5">
                    {evidence.risk_score ? `${Math.round(evidence.risk_score)}/100` : evidence.severity}
                  </div>
                </div>
                <div className="rounded-xl border border-white/10 bg-black/30 p-3">
                  <div className="text-[11px] text-slate-400">AI Confidence</div>
                  <div className="text-lg font-semibold text-emerald-300 mt-0.5">
                    {evidence.confidence ? `${Math.round(evidence.confidence * 100)}%` : '--'}
                  </div>
                </div>
                <div className="rounded-xl border border-white/10 bg-black/30 p-3">
                  <div className="text-[11px] text-slate-400">Status</div>
                  <div className="text-lg font-semibold text-white mt-0.5">{evidence.status}</div>
                </div>
              </div>
            </div>

            {/* 2. Why did AI flag it? */}
            {evidence.feature_attributions && evidence.feature_attributions.length > 0 && (
              <div className="space-y-2.5">
                <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
                  2. Why the AI flagged this
                </div>
                <div className="space-y-2">
                  {evidence.feature_attributions.slice(0, 3).map((attr) => (
                    <div key={attr.feature} className="rounded-xl border border-white/10 bg-black/30 p-3 space-y-1.5">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-medium text-white">{attr.label}</span>
                        <span className="text-amber-300 font-mono">{attr.impact_pct}% impact</span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-white/10 overflow-hidden">
                        <div
                          className="h-full rounded-full bg-indigo-400"
                          style={{ width: `${Math.min(100, Math.max(8, attr.impact_pct))}%` }}
                        />
                      </div>
                      <p className="text-[11px] text-slate-400">{attr.reason}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* 3. What should you do? */}
            {evidence.remediation_steps && evidence.remediation_steps.length > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
                  3. Recommended next steps
                </div>
                <ol className="list-decimal list-inside space-y-1.5 rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3.5 text-xs text-slate-200 leading-relaxed">
                  {evidence.remediation_steps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>
            )}

            {/* Action Footer */}
            <div className="flex items-center justify-end gap-3 border-t border-white/10 pt-4">
              {evidence.status !== 'RESOLVED' ? (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleAction('resolve')}
                  className="inline-flex items-center gap-2 rounded-full bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs px-5 py-2 transition-colors cursor-pointer"
                >
                  <Check className="w-3.5 h-3.5" />
                  Mark as Resolved
                </button>
              ) : (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleAction('reopen')}
                  className="inline-flex items-center gap-2 rounded-full border border-white/20 bg-white/5 hover:bg-white/10 text-white font-medium text-xs px-5 py-2 transition-colors cursor-pointer"
                >
                  Reopen Threat
                </button>
              )}
              <button
                type="button"
                onClick={onClose}
                className="rounded-full border border-white/15 px-4 py-2 text-xs text-slate-300 hover:bg-white/10 transition-colors cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
