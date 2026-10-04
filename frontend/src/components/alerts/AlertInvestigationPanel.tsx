import React, { useState, useEffect } from 'react';
import { X, ArrowDown, Shield, Activity, CheckCircle, RefreshCw, AlertCircle, Clock } from 'lucide-react';

export interface AlertDetailData {
  id: string;
  event_id: string;
  timestamp: string;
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
  decision: string;
  source_type: string;
  severity: 'MEDIUM' | 'HIGH' | 'CRITICAL';
  status: 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED';
  created_at: string;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
  model_version: string;
  calibration_version: string;
  objective_explanation: string;
}

interface AlertInvestigationPanelProps {
  alertId: string | null;
  initialAlert?: Partial<AlertDetailData> | null;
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

export const AlertInvestigationPanel: React.FC<AlertInvestigationPanelProps> = ({
  alertId,
  initialAlert,
  onClose,
  onAlertUpdated,
}) => {
  const [alert, setAlert] = useState<AlertDetailData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  useEffect(() => {
    if (!alertId) {
      setAlert(null);
      return;
    }

    let isMounted = true;
    const fetchDetails = async () => {
      try {
        setLoading(true);
        setActionError(null);
        const res = await fetch(`/api/alerts/${alertId}`);
        if (!res.ok) {
          throw new Error(`Failed to load alert details (HTTP ${res.status})`);
        }
        const data: AlertDetailData = await res.json();
        if (isMounted) {
          setAlert(data);
        }
      } catch (err: any) {
        if (isMounted) {
          setActionError(err.message || 'Error fetching alert details');
          if (initialAlert && initialAlert.id === alertId) {
            setAlert(initialAlert as AlertDetailData);
          }
        }
      } finally {
        if (isMounted) setLoading(false);
      }
    };

    fetchDetails();
    return () => {
      isMounted = false;
    };
  }, [alertId, initialAlert]);

  const handleAction = async (action: 'acknowledge' | 'resolve' | 'reopen') => {
    if (!alert) return;
    try {
      setActionLoading(action);
      setActionError(null);
      const res = await fetch(`/api/alerts/${alert.id}/${action}`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `Failed to ${action} alert`);
      }

      // Update local state directly with backend response
      const updatedStatus = data.status as 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED';
      setAlert((prev) => (prev ? { ...prev, status: updatedStatus } : null));

      // Trigger parent refresh
      onAlertUpdated();
    } catch (err: any) {
      setActionError(err.message || `Action failed`);
    } finally {
      setActionLoading(null);
    }
  };

  if (!alertId) return null;

  const currentAlert = alert || (initialAlert as AlertDetailData | null);
  if (!currentAlert) return null;

  const score = currentAlert.anomaly_score || 0;
  const threshold = currentAlert.threshold || 0.6176;
  const difference = score - threshold;
  const diffStr = difference >= 0 ? `+${difference.toFixed(4)}` : difference.toFixed(4);

  const sevColor =
    currentAlert.severity === 'CRITICAL'
      ? 'bg-red-950/80 border-red-700 text-red-400'
      : currentAlert.severity === 'HIGH'
      ? 'bg-orange-950/80 border-orange-700 text-orange-400'
      : 'bg-amber-950/80 border-amber-700 text-amber-400';

  const statusColor =
    currentAlert.status === 'OPEN'
      ? 'bg-zinc-900 border-zinc-700 text-zinc-200'
      : currentAlert.status === 'ACKNOWLEDGED'
      ? 'bg-blue-950/80 border-blue-700 text-blue-300'
      : 'bg-emerald-950/80 border-emerald-700 text-emerald-300';

  return (
    <div
      className="fixed inset-0 z-50 bg-black/85 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="terminal-card bg-[#101012] border border-[#27272A] rounded-sm max-w-xl w-full max-h-[92vh] overflow-y-auto font-mono text-xs shadow-2xl animate-in fade-in zoom-in-95 duration-150"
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
            <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${sevColor}`}>
              {currentAlert.severity}
            </span>
            <span className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${statusColor}`}>
              {currentAlert.status}
            </span>
            <button
              onClick={onClose}
              className="p-1 text-zinc-400 hover:text-white hover:bg-zinc-800 rounded transition-colors ml-2"
              title="Close (Esc)"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {actionError && (
          <div className="mx-5 mt-4 p-2.5 bg-red-950/50 border border-red-800 text-red-300 text-xs rounded flex items-center space-x-2">
            <AlertCircle className="w-4 h-4 text-red-400 flex-shrink-0" />
            <span>{actionError}</span>
          </div>
        )}

        <div className="p-5 space-y-4">
          {/* 1. WHY WAS THIS FLAGGED? */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-4 rounded-sm space-y-2.5">
            <div className="text-[11px] text-zinc-400 font-bold tracking-wider uppercase">
              WHY WAS THIS FLAGGED?
            </div>
            <div className="grid grid-cols-3 gap-2.5 pt-1">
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
            </div>
          </div>

          {/* 2. FLOW DETAILS */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-4 rounded-sm space-y-3">
            <div className="text-[11px] text-zinc-400 font-bold tracking-wider uppercase">
              FLOW
            </div>
            <div className="flex flex-col items-center justify-center py-1 space-y-1">
              <div className="text-white text-xs font-semibold tracking-wide bg-zinc-900 px-3 py-1.5 rounded border border-zinc-800 font-mono">
                {currentAlert.source_ip}:{currentAlert.source_port}
              </div>
              <div className="text-zinc-500 py-0.5">
                <ArrowDown className="w-4 h-4 text-zinc-500" />
              </div>
              <div className="text-white text-xs font-semibold tracking-wide bg-zinc-900 px-3 py-1.5 rounded border border-zinc-800 font-mono">
                {currentAlert.destination_ip}:{currentAlert.destination_port}
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-center pt-2 border-t border-zinc-900">
              <div className="bg-zinc-900/50 p-2 rounded">
                <span className="text-zinc-500 text-[10px] uppercase block">Protocol</span>
                <span className="text-white font-bold">{currentAlert.protocol}</span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded">
                <span className="text-zinc-500 text-[10px] uppercase block">Scope</span>
                <span className="text-white font-bold">{currentAlert.traffic_scope || 'EXTERNAL'}</span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded">
                <span className="text-zinc-500 text-[10px] uppercase block">Packets</span>
                <span className="text-white font-bold">{currentAlert.packet_count?.toLocaleString() ?? 0}</span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded">
                <span className="text-zinc-500 text-[10px] uppercase block">Bytes</span>
                <span className="text-white font-bold">{formatBytes(currentAlert.byte_count || 0)}</span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded">
                <span className="text-zinc-500 text-[10px] uppercase block">Duration</span>
                <span className="text-white font-bold">{Math.round(currentAlert.duration || 0)} sec</span>
              </div>
            </div>
          </div>

          {/* 3. OBJECTIVE EXPLANATION */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-4 rounded-sm space-y-2">
            <div className="text-[11px] text-zinc-400 font-bold tracking-wider uppercase">
              OBJECTIVE EXPLANATION
            </div>
            <div className="p-3 bg-zinc-900/60 rounded border border-zinc-800 text-zinc-300 leading-relaxed text-xs">
              {currentAlert.objective_explanation ||
                `Statistical outlier identified by ${currentAlert.model_version || 'iso_forest_v1'}. Continuous anomaly score of ${(currentAlert.anomaly_score || 0).toFixed(4)} exceeds calibrated baseline threshold ${(currentAlert.threshold || 0.6176).toFixed(4)} (delta: ${diffStr}). Observed flow demonstrates anomalous distribution in canonical 9-feature space without speculative classification.`}
            </div>
          </div>

          {/* 4. ACTIONS */}
          <div className="border border-[#27272A] bg-zinc-950/90 p-4 rounded-sm space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-zinc-400 font-bold tracking-wider uppercase">
                ACTIONS
              </span>
              <span className="text-zinc-500 text-xs">
                CURRENT STATUS: <span className="font-bold text-white">{currentAlert.status}</span>
              </span>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <button
                onClick={() => handleAction('acknowledge')}
                disabled={currentAlert.status !== 'OPEN' || !!actionLoading}
                className={`py-2 px-3 rounded font-semibold text-xs border transition-colors ${
                  currentAlert.status === 'OPEN'
                    ? 'bg-blue-950/80 hover:bg-blue-900 border-blue-700 text-blue-200 cursor-pointer'
                    : 'bg-zinc-900/50 border-zinc-800 text-zinc-600 cursor-not-allowed'
                }`}
              >
                {actionLoading === 'acknowledge' ? 'SAVING...' : '[ ACKNOWLEDGE ]'}
              </button>
              <button
                onClick={() => handleAction('resolve')}
                disabled={currentAlert.status === 'RESOLVED' || !!actionLoading}
                className={`py-2 px-3 rounded font-semibold text-xs border transition-colors ${
                  currentAlert.status !== 'RESOLVED'
                    ? 'bg-emerald-950/80 hover:bg-emerald-900 border-emerald-700 text-emerald-200 cursor-pointer'
                    : 'bg-zinc-900/50 border-zinc-800 text-zinc-600 cursor-not-allowed'
                }`}
              >
                {actionLoading === 'resolve' ? 'SAVING...' : '[ RESOLVE ]'}
              </button>
              <button
                onClick={() => handleAction('reopen')}
                disabled={currentAlert.status === 'OPEN' || !!actionLoading}
                className={`py-2 px-3 rounded font-semibold text-xs border transition-colors ${
                  currentAlert.status !== 'OPEN'
                    ? 'bg-zinc-800 hover:bg-zinc-700 border-zinc-600 text-zinc-200 cursor-pointer'
                    : 'bg-zinc-900/50 border-zinc-800 text-zinc-600 cursor-not-allowed'
                }`}
              >
                {actionLoading === 'reopen' ? 'SAVING...' : '[ REOPEN ]'}
              </button>
            </div>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="border-t border-[#27272A] px-5 py-3 bg-zinc-900/60 flex items-center justify-between text-[11px] text-zinc-500">
          <div>
            Alert: <span className="font-mono text-zinc-400 select-all">{currentAlert.id}</span>
          </div>
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-200 rounded font-semibold text-xs transition-colors border border-zinc-700"
          >
            CLOSE
          </button>
        </div>
      </div>
    </div>
  );
};
