import React, { useState, useEffect, useCallback } from 'react';
import { X, ArrowRight, Shield, Check, Copy, AlertCircle, RefreshCw, Clock, Terminal } from 'lucide-react';

export interface AuditLogEntry {
  id: string;
  alert_id: string;
  action: 'ALERT_CREATED' | 'ACKNOWLEDGED' | 'RESOLVED' | 'REOPENED' | string;
  previous_status: string;
  new_status: string;
  timestamp: string;
  model_version?: string;
  calibration_version?: string;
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
  traffic_scope: string;
  packet_count: number;
  byte_count: number;
  duration: number;
  packets_per_sec: number;
  bytes_per_sec: number;
  anomaly_score: number;
  threshold: number;
  score_difference: number;
  difference: string;
  model_version: string;
  calibration_version: string;
  explanation: string;
  objective_explanation: string;
  source_type: string;
}

interface AlertInvestigationPanelProps {
  alertId: string | null;
  initialAlert?: any;
  onClose: () => void;
  onAlertUpdated: () => void;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatAuditTime(isoStr: string): string {
  if (!isoStr) return '--:--:--';
  try {
    const d = new Date(isoStr);
    if (isNaN(d.getTime())) return isoStr;
    const hours = String(d.getHours()).padStart(2, '0');
    const minutes = String(d.getMinutes()).padStart(2, '0');
    const seconds = String(d.getSeconds()).padStart(2, '0');
    return `${hours}:${minutes}:${seconds}`;
  } catch {
    return isoStr;
  }
}

export const AlertInvestigationPanel: React.FC<AlertInvestigationPanelProps> = ({
  alertId,
  initialAlert,
  onClose,
  onAlertUpdated,
}) => {
  const [evidence, setEvidence] = useState<AlertEvidenceData | null>(null);
  const [history, setHistory] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean>(false);

  // Close on Escape key
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  // Fetch Evidence and History
  const fetchEvidenceAndHistory = useCallback(async () => {
    if (!alertId) return;
    try {
      setLoading(true);
      setActionError(null);

      // Fetch Evidence package
      const evRes = await fetch(`/api/alerts/${alertId}/evidence`);
      if (!evRes.ok) {
        throw new Error(`Failed to load alert evidence (HTTP ${evRes.status})`);
      }
      const evData: AlertEvidenceData = await evRes.json();
      setEvidence(evData);

      // Fetch Chronological Audit History
      const histRes = await fetch(`/api/alerts/${alertId}/history`);
      if (histRes.ok) {
        const histData = await histRes.json();
        setHistory(histData.history || []);
      }
    } catch (err: any) {
      setActionError(err.message || 'Error fetching alert investigation data');
      // Fallback to initial alert props if available
      if (initialAlert && initialAlert.id === alertId) {
        setEvidence({
          alert_id: initialAlert.id,
          event_id: initialAlert.event_id || '',
          timestamp: initialAlert.timestamp || initialAlert.created_at || '',
          severity: initialAlert.severity || 'MEDIUM',
          status: initialAlert.status || 'OPEN',
          source_ip: initialAlert.source_ip || '',
          source_port: initialAlert.source_port || 0,
          destination_ip: initialAlert.destination_ip || '',
          destination_port: initialAlert.destination_port || 0,
          protocol: initialAlert.protocol || 'TCP',
          traffic_scope: initialAlert.traffic_scope || 'EXTERNAL',
          packet_count: initialAlert.packet_count || 0,
          byte_count: initialAlert.byte_count || 0,
          duration: initialAlert.duration || 0,
          packets_per_sec: initialAlert.packets_per_sec || 0,
          bytes_per_sec: initialAlert.bytes_per_sec || 0,
          anomaly_score: initialAlert.anomaly_score || 0,
          threshold: initialAlert.threshold || 0.6176,
          score_difference: (initialAlert.anomaly_score || 0) - (initialAlert.threshold || 0.6176),
          difference: '',
          model_version: initialAlert.model_version || 'iso_forest_v1',
          calibration_version: initialAlert.calibration_version || 'calibration_v1',
          explanation: initialAlert.objective_explanation || '',
          objective_explanation: initialAlert.objective_explanation || '',
          source_type: initialAlert.source_type || 'LIVE',
        });
      }
    } finally {
      setLoading(false);
    }
  }, [alertId, initialAlert]);

  useEffect(() => {
    fetchEvidenceAndHistory();
  }, [fetchEvidenceAndHistory]);

  // Handle Analyst Actions: Acknowledge, Resolve, Reopen
  const handleAction = async (action: 'acknowledge' | 'resolve' | 'reopen') => {
    if (!evidence) return;
    try {
      setActionLoading(action);
      setActionError(null);
      const res = await fetch(`/api/alerts/${evidence.alert_id}/${action}`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `Failed to ${action} alert`);
      }

      // Immediately update local displayed status
      const updatedStatus = data.status as 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED';
      setEvidence((prev) => (prev ? { ...prev, status: updatedStatus } : null));

      // Refresh chronological audit history immediately
      const histRes = await fetch(`/api/alerts/${evidence.alert_id}/history`);
      if (histRes.ok) {
        const histData = await histRes.json();
        setHistory(histData.history || []);
      }

      // Trigger parent dashboard refresh (counters and queue) without full page reload
      onAlertUpdated();
    } catch (err: any) {
      setActionError(err.message || 'Action failed');
    } finally {
      setActionLoading(null);
    }
  };

  // Structured Evidence Export to Clipboard
  const handleCopyEvidence = async () => {
    if (!evidence) return;

    const score = evidence.anomaly_score ?? 0;
    const thresh = evidence.threshold ?? 0.6176;
    const diff = score - thresh;
    const diffStr = diff >= 0 ? `+${diff.toFixed(4)}` : diff.toFixed(4);

    const formattedText = `NEXUS-NDR ALERT EVIDENCE

Alert ID: ${evidence.alert_id}
Event ID: ${evidence.event_id}

Severity: ${evidence.severity}
Status: ${evidence.status}

Source: ${evidence.source_ip}:${evidence.source_port}
Destination: ${evidence.destination_ip}:${evidence.destination_port}
Protocol: ${evidence.protocol}
Scope: ${evidence.traffic_scope || 'EXTERNAL'}

Packets: ${evidence.packet_count}
Bytes: ${evidence.byte_count}
Duration: ${evidence.duration}s

Anomaly Score: ${score.toFixed(4)}
Threshold: ${thresh.toFixed(4)}
Difference: ${diffStr}

Model: ${evidence.model_version || 'iso_forest_v1'}
Calibration: ${evidence.calibration_version || 'calibration_v1'}

Explanation:
${evidence.objective_explanation || evidence.explanation || 'Statistical outlier identified by iso_forest_v1.'}`;

    try {
      await navigator.clipboard.writeText(formattedText);
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      // Fallback for browsers with strict clipboard permissions
      const textarea = document.createElement('textarea');
      textarea.value = formattedText;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    }
  };

  if (!alertId) return null;

  const score = evidence?.anomaly_score || 0;
  const threshold = evidence?.threshold || 0.6176;
  const difference = score - threshold;
  const diffStr = difference >= 0 ? `+${difference.toFixed(4)}` : difference.toFixed(4);

  const sevColor =
    evidence?.severity === 'CRITICAL'
      ? 'bg-red-950/80 border-red-700 text-red-400'
      : evidence?.severity === 'HIGH'
      ? 'bg-orange-950/80 border-orange-700 text-orange-400'
      : 'bg-amber-950/80 border-amber-700 text-amber-400';

  const statusColor =
    evidence?.status === 'OPEN'
      ? 'bg-zinc-900 border-zinc-700 text-zinc-200'
      : evidence?.status === 'ACKNOWLEDGED'
      ? 'bg-blue-950/80 border-blue-700 text-blue-300'
      : 'bg-emerald-950/80 border-emerald-700 text-emerald-300';

  return (
    <div
      className="fixed inset-0 z-50 bg-black/85 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="terminal-card bg-[#101012] border border-[#27272A] rounded-sm max-w-2xl w-full max-h-[92vh] overflow-y-auto font-mono text-xs shadow-2xl animate-in fade-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Panel Header */}
        <div className="flex items-center justify-between border-b border-[#27272A] px-5 py-3.5 bg-zinc-900/80">
          <div className="flex items-center space-x-2.5">
            <Shield className="w-4 h-4 text-amber-400" />
            <span className="font-bold text-white tracking-wider text-sm">
              ALERT INVESTIGATION
            </span>
          </div>
          <div className="flex items-center space-x-2">
            {evidence && (
              <>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${sevColor}`}>
                  {evidence.severity}
                </span>
                <span className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${statusColor}`}>
                  {evidence.status}
                </span>
              </>
            )}
            <button
              onClick={onClose}
              className="p-1 text-zinc-400 hover:text-white hover:bg-zinc-800 rounded transition-colors ml-2"
              title="Close (Esc)"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Action Error Banner */}
        {actionError && (
          <div className="mx-5 mt-4 p-2.5 bg-red-950/50 border border-red-800 text-red-300 text-xs rounded flex items-center space-x-2">
            <AlertCircle className="w-4 h-4 text-red-400 flex-shrink-0" />
            <span>{actionError}</span>
          </div>
        )}

        {loading && !evidence ? (
          <div className="p-8 text-center text-zinc-500 flex items-center justify-center space-x-2">
            <RefreshCw className="w-4 h-4 animate-spin text-zinc-400" />
            <span>Loading authentic alert evidence...</span>
          </div>
        ) : evidence ? (
          <div className="p-5 space-y-4">
            {/* SECTION 1: [ ALERT ] */}
            <div className="border border-[#27272A] bg-zinc-950/70 p-4 rounded-sm space-y-3">
              <div className="flex items-center justify-between border-b border-zinc-900 pb-2">
                <span className="text-[11px] text-zinc-400 font-bold tracking-wider uppercase">
                  [ ALERT ]
                </span>
                <span className="text-[10px] text-zinc-500 font-mono">
                  SOURCE: <span className="text-emerald-400 font-semibold">{evidence.source_type || 'LIVE'}</span>
                </span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
                <div>
                  <span className="text-[10px] text-zinc-500 uppercase block">Severity</span>
                  <span className={`font-bold text-xs ${
                    evidence.severity === 'CRITICAL' ? 'text-red-400' :
                    evidence.severity === 'HIGH' ? 'text-orange-400' : 'text-amber-400'
                  }`}>
                    {evidence.severity}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-zinc-500 uppercase block">Status</span>
                  <span className="text-white font-bold text-xs">
                    {evidence.status}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-zinc-500 uppercase block">Timestamp</span>
                  <span className="text-zinc-300 text-xs font-mono">
                    {evidence.timestamp ? new Date(evidence.timestamp).toLocaleString() : 'N/A'}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-zinc-500 uppercase block">Alert / Event ID</span>
                  <span className="text-zinc-400 text-[10px] font-mono truncate block" title={`Alert: ${evidence.alert_id}\nEvent: ${evidence.event_id}`}>
                    {evidence.alert_id.slice(0, 8)}... / {evidence.event_id.slice(0, 8)}...
                  </span>
                </div>
              </div>
            </div>

            {/* SECTION 2: [ FLOW ] */}
            <div className="border border-[#27272A] bg-zinc-950/70 p-4 rounded-sm space-y-3">
              <div className="text-[11px] text-zinc-400 font-bold tracking-wider uppercase border-b border-zinc-900 pb-2">
                [ FLOW ]
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 bg-zinc-900/50 p-2.5 rounded border border-zinc-800/80">
                <div className="flex items-center space-x-2 text-xs font-mono">
                  <span className="text-white font-semibold bg-zinc-950 px-2.5 py-1 rounded border border-zinc-800">
                    {evidence.source_ip}:{evidence.source_port}
                  </span>
                  <ArrowRight className="w-4 h-4 text-zinc-500" />
                  <span className="text-white font-semibold bg-zinc-950 px-2.5 py-1 rounded border border-zinc-800">
                    {evidence.destination_ip}:{evidence.destination_port}
                  </span>
                </div>
                <div className="flex items-center space-x-2 text-[10px]">
                  <span className="px-2 py-0.5 bg-zinc-800 text-zinc-300 rounded font-semibold">
                    {evidence.protocol}
                  </span>
                  <span className="px-2 py-0.5 bg-zinc-800 text-zinc-300 rounded font-semibold">
                    {evidence.traffic_scope || 'EXTERNAL'}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-3 sm:grid-cols-5 gap-2 text-center pt-1">
                <div className="bg-zinc-900/40 p-2 rounded border border-zinc-900">
                  <span className="text-zinc-500 text-[10px] uppercase block">Packets</span>
                  <span className="text-white font-bold">{evidence.packet_count?.toLocaleString() ?? 0}</span>
                </div>
                <div className="bg-zinc-900/40 p-2 rounded border border-zinc-900">
                  <span className="text-zinc-500 text-[10px] uppercase block">Bytes</span>
                  <span className="text-white font-bold">{formatBytes(evidence.byte_count || 0)}</span>
                </div>
                <div className="bg-zinc-900/40 p-2 rounded border border-zinc-900">
                  <span className="text-zinc-500 text-[10px] uppercase block">Duration</span>
                  <span className="text-white font-bold">{evidence.duration || 0}s</span>
                </div>
                <div className="bg-zinc-900/40 p-2 rounded border border-zinc-900">
                  <span className="text-zinc-500 text-[10px] uppercase block">Packets/sec</span>
                  <span className="text-white font-bold">{evidence.packets_per_sec?.toFixed(1) ?? '0.0'}</span>
                </div>
                <div className="bg-zinc-900/40 p-2 rounded border border-zinc-900 col-span-2 sm:col-span-1">
                  <span className="text-zinc-500 text-[10px] uppercase block">Bytes/sec</span>
                  <span className="text-white font-bold">{formatBytes(evidence.bytes_per_sec || 0)}/s</span>
                </div>
              </div>
            </div>

            {/* SECTION 3: [ ML EVIDENCE ] */}
            <div className="border border-[#27272A] bg-zinc-950/70 p-4 rounded-sm space-y-3">
              <div className="text-[11px] text-zinc-400 font-bold tracking-wider uppercase border-b border-zinc-900 pb-2">
                [ ML EVIDENCE ]
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5">
                <div className="bg-zinc-900/60 p-2.5 rounded border border-zinc-800">
                  <span className="text-[10px] text-zinc-500 uppercase block">Score</span>
                  <span className="text-base font-bold text-red-400 font-mono">
                    {score.toFixed(4)}
                  </span>
                </div>
                <div className="bg-zinc-900/60 p-2.5 rounded border border-zinc-800">
                  <span className="text-[10px] text-zinc-500 uppercase block">Threshold</span>
                  <span className="text-base font-bold text-amber-400 font-mono">
                    {threshold.toFixed(4)}
                  </span>
                </div>
                <div className="bg-zinc-900/60 p-2.5 rounded border border-zinc-800">
                  <span className="text-[10px] text-zinc-500 uppercase block">Difference</span>
                  <span className="text-base font-bold text-red-300 font-mono">
                    {diffStr}
                  </span>
                </div>
                <div className="bg-zinc-900/60 p-2.5 rounded border border-zinc-800">
                  <span className="text-[10px] text-zinc-500 uppercase block">Model</span>
                  <span className="text-xs font-semibold text-zinc-300 font-mono">
                    {evidence.model_version || 'iso_forest_v1'}
                  </span>
                </div>
                <div className="bg-zinc-900/60 p-2.5 rounded border border-zinc-800">
                  <span className="text-[10px] text-zinc-500 uppercase block">Calibration</span>
                  <span className="text-xs font-semibold text-zinc-300 font-mono">
                    {evidence.calibration_version || 'calibration_v1'}
                  </span>
                </div>
              </div>

              {/* Objective Explanation */}
              <div className="p-3 bg-zinc-900/60 rounded border border-zinc-800 text-zinc-300 leading-relaxed text-xs">
                {evidence.objective_explanation || evidence.explanation ||
                  `Statistical outlier identified by ${evidence.model_version || 'iso_forest_v1'}. Continuous anomaly score of ${score.toFixed(4)} exceeds calibrated baseline threshold ${threshold.toFixed(4)} (delta: ${diffStr}). Observed flow demonstrates anomalous distribution in canonical 9-feature space without speculative classification.`}
              </div>
            </div>

            {/* SECTION 4: [ AUDIT HISTORY ] */}
            <div className="border border-[#27272A] bg-zinc-950/70 p-4 rounded-sm space-y-3">
              <div className="flex items-center justify-between border-b border-zinc-900 pb-2">
                <span className="text-[11px] text-zinc-400 font-bold tracking-wider uppercase">
                  [ AUDIT HISTORY ]
                </span>
                <span className="text-[10px] text-zinc-500">
                  {history.length} {history.length === 1 ? 'RECORD' : 'RECORDS'} (CHRONOLOGICAL)
                </span>
              </div>

              {history.length === 0 ? (
                <div className="text-zinc-500 text-xs py-2 italic">
                  No audit history records available.
                </div>
              ) : (
                <div className="space-y-1.5 pt-1">
                  {history.map((item, idx) => (
                    <div
                      key={item.id || idx}
                      className="flex items-center justify-between py-1.5 px-2.5 rounded bg-zinc-900/50 border border-zinc-900 text-xs font-mono"
                    >
                      <div className="flex items-center space-x-3">
                        <Clock className="w-3.5 h-3.5 text-zinc-500 flex-shrink-0" />
                        <span className="text-zinc-400">{formatAuditTime(item.timestamp)}</span>
                        <span
                          className={`font-bold ${
                            item.action === 'ALERT_CREATED'
                              ? 'text-amber-400'
                              : item.action === 'ACKNOWLEDGED'
                              ? 'text-blue-400'
                              : item.action === 'RESOLVED'
                              ? 'text-emerald-400'
                              : 'text-purple-400'
                          }`}
                        >
                          {item.action.replace('_', ' ')}
                        </span>
                      </div>
                      <div className="text-[11px] text-zinc-500">
                        {item.previous_status} → {item.new_status}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* ANALYST ACTIONS & COPY EVIDENCE */}
            <div className="border border-[#27272A] bg-zinc-950/90 p-4 rounded-sm space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-zinc-400 font-bold tracking-wider uppercase">
                  ANALYST ACTIONS
                </span>
                <button
                  onClick={handleCopyEvidence}
                  className="flex items-center space-x-1.5 px-3 py-1 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 border border-zinc-700 rounded text-xs transition-colors cursor-pointer"
                  title="Copy structured alert evidence to clipboard"
                >
                  {copied ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span className="text-emerald-400 font-semibold">COPIED EVIDENCE</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5 text-zinc-400" />
                      <span>[ COPY EVIDENCE ]</span>
                    </>
                  )}
                </button>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <button
                  onClick={() => handleAction('acknowledge')}
                  disabled={evidence.status !== 'OPEN' || !!actionLoading}
                  className={`py-2 px-3 rounded font-semibold text-xs border transition-colors ${
                    evidence.status === 'OPEN'
                      ? 'bg-blue-950/80 hover:bg-blue-900 border-blue-700 text-blue-200 cursor-pointer'
                      : 'bg-zinc-900/50 border-zinc-800 text-zinc-600 cursor-not-allowed'
                  }`}
                >
                  {actionLoading === 'acknowledge' ? 'SAVING...' : '[ ACKNOWLEDGE ]'}
                </button>
                <button
                  onClick={() => handleAction('resolve')}
                  disabled={evidence.status === 'RESOLVED' || !!actionLoading}
                  className={`py-2 px-3 rounded font-semibold text-xs border transition-colors ${
                    evidence.status !== 'RESOLVED'
                      ? 'bg-emerald-950/80 hover:bg-emerald-900 border-emerald-700 text-emerald-200 cursor-pointer'
                      : 'bg-zinc-900/50 border-zinc-800 text-zinc-600 cursor-not-allowed'
                  }`}
                >
                  {actionLoading === 'resolve' ? 'SAVING...' : '[ RESOLVE ]'}
                </button>
                <button
                  onClick={() => handleAction('reopen')}
                  disabled={evidence.status === 'OPEN' || !!actionLoading}
                  className={`py-2 px-3 rounded font-semibold text-xs border transition-colors ${
                    evidence.status !== 'OPEN'
                      ? 'bg-zinc-800 hover:bg-zinc-700 border-zinc-600 text-zinc-200 cursor-pointer'
                      : 'bg-zinc-900/50 border-zinc-800 text-zinc-600 cursor-not-allowed'
                  }`}
                >
                  {actionLoading === 'reopen' ? 'SAVING...' : '[ REOPEN ]'}
                </button>
              </div>
            </div>
          </div>
        ) : null}

        {/* Modal Footer */}
        <div className="border-t border-[#27272A] px-5 py-3 bg-zinc-900/60 flex items-center justify-between text-[11px] text-zinc-500">
          <div>
            Alert: <span className="font-mono text-zinc-400 select-all">{alertId}</span>
          </div>
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 rounded font-semibold text-xs transition-colors border border-zinc-700 cursor-pointer"
          >
            CLOSE
          </button>
        </div>
      </div>
    </div>
  );
};
