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

  const scorePercent = Math.min(Math.max((currentAlert.anomaly_score || 0) * 100, 0), 100);
  const thresholdPercent = Math.min(Math.max((currentAlert.threshold || 0.6176) * 100, 0), 100);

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
        className="terminal-card bg-[#101012] border border-[#27272A] rounded-sm max-w-2xl w-full max-h-[92vh] overflow-y-auto font-mono text-xs shadow-2xl animate-in fade-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Panel Header */}
        <div className="flex items-center justify-between border-b border-[#27272A] px-5 py-3.5 bg-zinc-900/80">
          <div className="flex items-center space-x-2.5">
            <Shield className="w-4 h-4 text-amber-400" />
            <span className="font-bold text-white tracking-wider text-sm">
              SOC ALERT INVESTIGATION & RESPONSE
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
          {/* Metadata Bar: Alert ID & Event ID */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
            <div className="p-2.5 bg-zinc-950/70 border border-[#27272A] rounded">
              <span className="text-zinc-500 uppercase text-[10px] block">Alert ID</span>
              <span className="text-zinc-200 font-mono select-all truncate block" title={currentAlert.id}>
                {currentAlert.id}
              </span>
            </div>
            <div className="p-2.5 bg-zinc-950/70 border border-[#27272A] rounded">
              <span className="text-zinc-500 uppercase text-[10px] block">Event ID</span>
              <span className="text-zinc-200 font-mono select-all truncate block" title={currentAlert.event_id}>
                {currentAlert.event_id}
              </span>
            </div>
          </div>

          {/* 1. 5-Tuple Network Flow */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-4 rounded-sm">
            <div className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase mb-2">
              OBSERVED 5-TUPLE NETWORK FLOW
            </div>
            <div className="flex flex-col items-center justify-center py-2 space-y-1">
              <div className="text-white text-sm font-semibold tracking-wide bg-zinc-900 px-3 py-1 rounded border border-zinc-800">
                {currentAlert.source_ip}:{currentAlert.source_port}
              </div>
              <div className="text-zinc-500 py-0.5">
                <ArrowDown className="w-4 h-4 text-zinc-500" />
              </div>
              <div className="text-white text-sm font-semibold tracking-wide bg-zinc-900 px-3 py-1 rounded border border-zinc-800">
                {currentAlert.destination_ip}:{currentAlert.destination_port}
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2 mt-3 pt-3 border-t border-zinc-900 text-center">
              <div className="bg-zinc-900/50 p-1.5 rounded">
                <span className="text-zinc-500 text-[10px] uppercase block">Protocol</span>
                <span className="text-white font-bold">{currentAlert.protocol}</span>
              </div>
              <div className="bg-zinc-900/50 p-1.5 rounded">
                <span className="text-zinc-500 text-[10px] uppercase block">Traffic Scope</span>
                <span className="text-white font-bold">{currentAlert.traffic_scope || 'EXTERNAL'}</span>
              </div>
            </div>
          </div>

          {/* 2. Physical Flow Telemetry */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm">
            <div className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase mb-2">
              PHYSICAL FLOW TELEMETRY
            </div>
            <div className="grid grid-cols-3 sm:grid-cols-5 gap-2 text-center">
              <div className="bg-zinc-900/50 p-2 rounded border border-zinc-800">
                <span className="text-zinc-500 text-[10px] uppercase block">Packets</span>
                <span className="text-white font-bold text-sm">
                  {currentAlert.packet_count?.toLocaleString() ?? 0}
                </span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded border border-zinc-800">
                <span className="text-zinc-500 text-[10px] uppercase block">Bytes</span>
                <span className="text-white font-bold text-sm">
                  {formatBytes(currentAlert.byte_count || 0)}
                </span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded border border-zinc-800">
                <span className="text-zinc-500 text-[10px] uppercase block">Duration</span>
                <span className="text-white font-bold text-sm">
                  {(currentAlert.duration || 0).toFixed(3)}s
                </span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded border border-zinc-800">
                <span className="text-zinc-500 text-[10px] uppercase block">Packets/Sec</span>
                <span className="text-white font-bold text-sm">
                  {(currentAlert.packets_per_sec || 0).toFixed(1)}
                </span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded border border-zinc-800">
                <span className="text-zinc-500 text-[10px] uppercase block">Bytes/Sec</span>
                <span className="text-white font-bold text-sm">
                  {formatBytes(currentAlert.bytes_per_sec || 0)}/s
                </span>
              </div>
            </div>
          </div>

          {/* 3. ML Anomaly Scoring & Calibration */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase">
                MODEL INFERENCE & CALIBRATION
              </span>
              <span className="text-[10px] text-zinc-400">
                {currentAlert.model_version || 'iso_forest_v1'} :: {currentAlert.calibration_version || 'calibration_v1'}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="bg-zinc-900/60 p-2.5 rounded border border-zinc-800 flex justify-between items-center">
                <span className="text-zinc-400">Anomaly Score:</span>
                <span className="text-base font-bold font-mono text-red-400">
                  {currentAlert.anomaly_score?.toFixed(4) ?? '--'}
                </span>
              </div>
              <div className="bg-zinc-900/60 p-2.5 rounded border border-zinc-800 flex justify-between items-center">
                <span className="text-zinc-400">Calibration Threshold:</span>
                <span className="text-base font-bold font-mono text-amber-400">
                  {currentAlert.threshold?.toFixed(4) ?? '0.6176'}
                </span>
              </div>
            </div>

            {/* Score Bar */}
            <div className="space-y-1 pt-1">
              <div className="flex justify-between text-[10px] text-zinc-500">
                <span>0.00 (Normal)</span>
                <span>Threshold: {currentAlert.threshold?.toFixed(4)}</span>
                <span>1.00 (Anomaly)</span>
              </div>
              <div className="w-full bg-zinc-900 h-2 rounded overflow-hidden relative border border-zinc-800">
                <div
                  className="h-full bg-red-500 transition-all"
                  style={{ width: `${scorePercent}%` }}
                />
                <div
                  className="absolute top-0 bottom-0 w-0.5 bg-amber-400 z-10"
                  style={{ left: `${thresholdPercent}%` }}
                />
              </div>
            </div>
          </div>

          {/* 4. Objective Anomaly Explanation */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm space-y-1.5">
            <div className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase">
              OBJECTIVE ANOMALY EXPLANATION
            </div>
            <div className="p-3 bg-zinc-900/60 rounded border border-zinc-800/80 text-zinc-300 leading-relaxed text-[11px]">
              {currentAlert.objective_explanation ||
                `Statistical outlier identified by ${currentAlert.model_version || 'iso_forest_v1'}. Continuous anomaly score of ${(currentAlert.anomaly_score || 0).toFixed(4)} exceeds calibrated baseline threshold ${(currentAlert.threshold || 0.6176).toFixed(4)} (delta: +${((currentAlert.anomaly_score || 0) - (currentAlert.threshold || 0.6176)).toFixed(4)}). Flow demonstrates anomalous distribution in 9-feature space without speculative classification.`}
            </div>
          </div>

          {/* 5. Analyst Response Actions (Requirement 3: OPEN <-> ACKNOWLEDGED <-> RESOLVED) */}
          <div className="border border-[#27272A] bg-zinc-950/90 p-4 rounded-sm space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase">
                ANALYST LIFECYCLE ACTIONS
              </span>
              <span className="text-zinc-500 text-[10px]">
                CURRENT STATUS: <span className="font-bold text-white">{currentAlert.status}</span>
              </span>
            </div>

            <div className="flex items-center space-x-3">
              {currentAlert.status === 'OPEN' && (
                <>
                  <button
                    onClick={() => handleAction('acknowledge')}
                    disabled={!!actionLoading}
                    className="flex-1 py-2 px-3 bg-blue-950/70 hover:bg-blue-900 border border-blue-700 text-blue-200 rounded font-semibold transition-colors disabled:opacity-50 text-center"
                  >
                    {actionLoading === 'acknowledge' ? 'TRANSITIONING...' : 'ACKNOWLEDGE ALERT'}
                  </button>
                  <button
                    onClick={() => handleAction('resolve')}
                    disabled={!!actionLoading}
                    className="flex-1 py-2 px-3 bg-emerald-950/70 hover:bg-emerald-900 border border-emerald-700 text-emerald-200 rounded font-semibold transition-colors disabled:opacity-50 text-center"
                  >
                    {actionLoading === 'resolve' ? 'RESOLVING...' : 'RESOLVE ALERT'}
                  </button>
                </>
              )}

              {currentAlert.status === 'ACKNOWLEDGED' && (
                <>
                  <button
                    onClick={() => handleAction('resolve')}
                    disabled={!!actionLoading}
                    className="flex-1 py-2 px-3 bg-emerald-950/70 hover:bg-emerald-900 border border-emerald-700 text-emerald-200 rounded font-semibold transition-colors disabled:opacity-50 text-center"
                  >
                    {actionLoading === 'resolve' ? 'RESOLVING...' : 'RESOLVE ALERT'}
                  </button>
                  <button
                    onClick={() => handleAction('reopen')}
                    disabled={!!actionLoading}
                    className="flex-1 py-2 px-3 bg-zinc-800 hover:bg-zinc-700 border border-zinc-600 text-zinc-200 rounded font-semibold transition-colors disabled:opacity-50 text-center"
                  >
                    {actionLoading === 'reopen' ? 'REOPENING...' : 'REOPEN ALERT'}
                  </button>
                </>
              )}

              {currentAlert.status === 'RESOLVED' && (
                <button
                  onClick={() => handleAction('reopen')}
                  disabled={!!actionLoading}
                  className="w-full py-2 px-3 bg-zinc-800 hover:bg-zinc-700 border border-zinc-600 text-zinc-200 rounded font-semibold transition-colors disabled:opacity-50 text-center"
                >
                  {actionLoading === 'reopen' ? 'REOPENING...' : 'REOPEN ALERT'}
                </button>
              )}
            </div>

            <div className="flex items-center justify-between text-[10px] text-zinc-500 pt-1">
              <span>Created: {new Date(currentAlert.created_at).toLocaleString()}</span>
              {currentAlert.acknowledged_at && (
                <span>Ack: {new Date(currentAlert.acknowledged_at).toLocaleTimeString()}</span>
              )}
              {currentAlert.resolved_at && (
                <span>Resolved: {new Date(currentAlert.resolved_at).toLocaleTimeString()}</span>
              )}
            </div>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="border-t border-[#27272A] px-5 py-3 bg-zinc-900/60 flex justify-end">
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
