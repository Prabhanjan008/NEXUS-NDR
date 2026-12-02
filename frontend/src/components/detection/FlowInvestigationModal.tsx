import React, { useState, useEffect } from 'react';
import { X, ArrowDown, Shield, ChevronDown, ChevronRight, Activity } from 'lucide-react';
import { DetectionResultItem } from './RealtimeDetectionPanel';

interface FlowInvestigationModalProps {
  detection: DetectionResultItem | null;
  onClose: () => void;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

export const FlowInvestigationModal: React.FC<FlowInvestigationModalProps> = ({
  detection,
  onClose,
}) => {
  const [showTechnicalDetails, setShowTechnicalDetails] = useState<boolean>(false);
  const [intelData, setIntelData] = useState<any | null>(null);
  const [intelLoading, setIntelLoading] = useState<boolean>(false);

  useEffect(() => {
    if (!detection) {
      setIntelData(null);
      return;
    }
    let active = true;
    const fetchClassification = async () => {
      try {
        setIntelLoading(true);
        const res = await fetch('/api/threat/classify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            source_ip: detection.source_ip,
            destination_ip: detection.destination_ip,
            source_port: detection.source_port || 0,
            destination_port: detection.destination_port || 0,
            protocol: detection.protocol || 'TCP',
            packet_count: Math.max(1, detection.packet_count || 1),
            byte_count: Math.max(0, detection.byte_count || 0),
            duration: Math.max(0.001, detection.duration || 0.001),
            traffic_scope: detection.traffic_scope,
          }),
        });
        if (res.ok && active) {
          setIntelData(await res.json());
        }
      } catch (err) {
        console.error('Flow classification fetch failed:', err);
      } finally {
        if (active) setIntelLoading(false);
      }
    };
    fetchClassification();
    return () => {
      active = false;
    };
  }, [detection]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  if (!detection) return null;

  const isAnomalous = detection.decision === 'ANOMALOUS';
  const scorePercent = Math.min(Math.max(detection.anomaly_score * 100, 0), 100);
  const thresholdPercent = Math.min(Math.max(detection.threshold * 100, 0), 100);
  const durationSec = Math.max(detection.duration, 0.0001);

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="terminal-card bg-[#121214] border border-[#27272A] rounded-sm max-w-xl w-full max-h-[90vh] overflow-y-auto font-mono text-xs shadow-2xl animate-in fade-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[#27272A] px-5 py-3.5 bg-zinc-900/60">
          <div className="flex items-center space-x-2">
            <Shield className={`w-4 h-4 ${isAnomalous ? 'text-red-400' : 'text-emerald-400'}`} />
            <span className="font-bold text-white tracking-wider text-sm">
              FLOW INVESTIGATION
            </span>
          </div>
          <button
            onClick={onClose}
            className="p-1 text-zinc-400 hover:text-white hover:bg-zinc-800 rounded transition-colors"
            title="Close (Esc)"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {/* 1. FLOW */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-4 rounded-sm">
            <div className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase mb-2">
              FLOW
            </div>
            <div className="flex flex-col items-center justify-center py-2 space-y-1">
              <div className="text-white text-sm font-semibold tracking-wide bg-zinc-900/80 px-3 py-1 rounded border border-zinc-800">
                {detection.source_ip}:{detection.source_port}
              </div>
              <div className="text-zinc-500 py-0.5">
                <ArrowDown className="w-4 h-4 text-zinc-500" />
              </div>
              <div className="text-white text-sm font-semibold tracking-wide bg-zinc-900/80 px-3 py-1 rounded border border-zinc-800">
                {detection.destination_ip}:{detection.destination_port}
              </div>
            </div>
          </div>

          {/* 2. PROTOCOL */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm flex items-center justify-between">
            <span className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase">
              PROTOCOL
            </span>
            <span className="text-white font-bold px-2.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 tracking-wider">
              {detection.protocol}
            </span>
          </div>

          {/* 3. TRAFFIC */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm space-y-2">
            <div className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase mb-1">
              TRAFFIC
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div className="bg-zinc-900/50 p-2 rounded border border-zinc-800/80">
                <span className="text-zinc-500 text-[10px] block">Packets</span>
                <span className="text-white font-bold text-sm">
                  {detection.packet_count.toLocaleString()}
                </span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded border border-zinc-800/80">
                <span className="text-zinc-500 text-[10px] block">Bytes</span>
                <span className="text-white font-bold text-sm">
                  {formatBytes(detection.byte_count)}
                </span>
                <span className="text-[10px] text-zinc-500 block truncate">
                  {detection.byte_count.toLocaleString()} B
                </span>
              </div>
              <div className="bg-zinc-900/50 p-2 rounded border border-zinc-800/80">
                <span className="text-zinc-500 text-[10px] block">Duration</span>
                <span className="text-white font-bold text-sm">
                  {detection.duration}s
                </span>
                <span className="text-[10px] text-zinc-500 block">
                  {Math.round(detection.duration * 1000)} ms
                </span>
              </div>
            </div>
          </div>

          {/* 4. ANOMALY */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm space-y-2.5">
            <div className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase">
              ANOMALY
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="flex justify-between items-center bg-zinc-900/60 p-2 rounded border border-zinc-800">
                <span className="text-zinc-400">Score:</span>
                <span
                  className={`text-base font-bold font-mono ${
                    isAnomalous ? 'text-red-400' : 'text-zinc-200'
                  }`}
                >
                  {detection.anomaly_score.toFixed(4)}
                </span>
              </div>
              <div className="flex justify-between items-center bg-zinc-900/60 p-2 rounded border border-zinc-800">
                <span className="text-zinc-400">Threshold:</span>
                <span className="text-base font-bold font-mono text-amber-400">
                  {detection.threshold.toFixed(4)}
                </span>
              </div>
            </div>

            {/* Score Bar */}
            <div className="space-y-1 pt-1">
              <div className="flex justify-between text-[10px] text-zinc-500">
                <span>0.00 (Normal)</span>
                <span>Threshold: {detection.threshold.toFixed(4)}</span>
                <span>1.00 (Anomaly)</span>
              </div>
              <div className="w-full bg-zinc-900 h-2 rounded overflow-hidden relative border border-zinc-800">
                <div
                  className={`h-full transition-all ${
                    isAnomalous ? 'bg-red-500' : 'bg-emerald-500'
                  }`}
                  style={{ width: `${scorePercent}%` }}
                />
                <div
                  className="absolute top-0 bottom-0 w-0.5 bg-amber-400 z-10"
                  style={{ left: `${thresholdPercent}%` }}
                />
              </div>
            </div>
          </div>

          {/* 5. DECISION */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm flex items-center justify-between">
            <span className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase">
              DECISION
            </span>
            <span
              className={`px-3 py-1 rounded font-bold text-xs tracking-wider border ${
                isAnomalous
                  ? 'bg-red-950/70 border-red-600 text-red-300'
                  : 'bg-emerald-950/60 border-emerald-600 text-emerald-300'
              }`}
            >
              {detection.decision}
            </span>
          </div>

          {/* 5B. ALERT SEVERITY & STATUS (When inspecting an Alert) */}
          {(detection.severity || detection.status || detection.alert_status) && (
            <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm grid grid-cols-2 gap-3">
              {detection.severity && (
                <div>
                  <span className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase block mb-1">
                    ALERT SEVERITY
                  </span>
                  <span
                    className={`inline-block px-2.5 py-0.5 rounded font-bold text-xs tracking-wider border ${
                      detection.severity === 'CRITICAL'
                        ? 'bg-red-950/80 border-red-700 text-red-400'
                        : detection.severity === 'HIGH'
                        ? 'bg-orange-950/80 border-orange-700 text-orange-400'
                        : 'bg-amber-950/80 border-amber-700 text-amber-400'
                    }`}
                  >
                    {detection.severity}
                  </span>
                </div>
              )}
              {(detection.status || detection.alert_status) && (
                <div>
                  <span className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase block mb-1">
                    ALERT STATUS
                  </span>
                  <span
                    className={`inline-block px-2.5 py-0.5 rounded font-bold text-xs tracking-wider border ${
                      (detection.status || detection.alert_status) === 'OPEN'
                        ? 'bg-zinc-900 border-zinc-700 text-zinc-200'
                        : (detection.status || detection.alert_status) === 'ACKNOWLEDGED'
                        ? 'bg-blue-950/70 border-blue-800 text-blue-300'
                        : 'bg-emerald-950/70 border-emerald-800 text-emerald-300'
                    }`}
                  >
                    {detection.status || detection.alert_status}
                  </span>
                </div>
              )}
            </div>
          )}

          {/* 5C. AI THREAT CLASSIFICATION & FEATURE EXPLAINABILITY (Phase 15) */}
          <div className="border border-sky-900/50 bg-slate-950/70 p-3.5 rounded-sm space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[10px] text-sky-400 font-semibold tracking-wider uppercase">
                AI THREAT CLASSIFICATION &amp; EXPLAINABILITY
              </span>
              {intelData?.mitre_id && intelData.mitre_id !== 'NONE' && (
                <span className="px-2 py-0.5 rounded bg-sky-950/80 border border-sky-700 text-sky-300 text-[10px] font-bold">
                  {intelData.mitre_id} · {intelData.mitre_tactic}
                </span>
              )}
            </div>
            {intelLoading ? (
              <div className="text-[11px] text-zinc-500">Running hybrid classifier &amp; feature attribution...</div>
            ) : intelData ? (
              <div className="space-y-2.5">
                <div className="grid grid-cols-3 gap-2">
                  <div className="bg-zinc-900/60 p-2 rounded border border-zinc-800">
                    <span className="text-[10px] text-zinc-500 block">Classification</span>
                    <span className={`font-bold text-[11px] ${intelData.attack_type === 'BENIGN_NORMAL' ? 'text-emerald-400' : 'text-rose-300'}`}>
                      {intelData.attack_label}
                    </span>
                  </div>
                  <div className="bg-zinc-900/60 p-2 rounded border border-zinc-800">
                    <span className="text-[10px] text-zinc-500 block">Confidence</span>
                    <span className="font-bold text-xs text-sky-300">
                      {(intelData.confidence * 100).toFixed(1)}%
                    </span>
                  </div>
                  <div className="bg-zinc-900/60 p-2 rounded border border-zinc-800">
                    <span className="text-[10px] text-zinc-500 block">Risk Score</span>
                    <span className={`font-bold text-xs ${intelData.risk_score >= 75 ? 'text-rose-400' : intelData.risk_score >= 45 ? 'text-amber-300' : 'text-emerald-400'}`}>
                      {intelData.risk_score} / 100
                    </span>
                  </div>
                </div>
                {intelData.narrative && (
                  <p className="text-[11px] text-zinc-300 bg-zinc-900/50 p-2 rounded border border-zinc-800 leading-relaxed">
                    {intelData.narrative}
                  </p>
                )}
                {intelData.feature_attributions && intelData.feature_attributions.length > 0 && (
                  <div className="space-y-1">
                    {intelData.feature_attributions.slice(0, 4).map((attr: any) => (
                      <div key={attr.feature} className="space-y-0.5">
                        <div className="flex justify-between text-[10px]">
                          <span className="text-zinc-300">{attr.label}</span>
                          <span className="text-amber-300 font-bold">{attr.impact_pct}% ({attr.direction})</span>
                        </div>
                        <div className="w-full h-1 bg-zinc-900 rounded overflow-hidden">
                          <div
                            className={attr.direction === 'ELEVATED' ? 'h-full bg-rose-500' : 'h-full bg-sky-400'}
                            style={{ width: `${Math.min(100, Math.max(5, attr.impact_pct))}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
                {intelData.ip_intel?.destination && (
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-zinc-400 border-t border-zinc-800/80 pt-2">
                    <span>
                      Dest Intel: <strong className="text-zinc-200">{intelData.ip_intel.destination.org_hint}</strong> ({intelData.ip_intel.destination.reputation})
                    </span>
                    <span>Service: {intelData.ip_intel.destination_service?.service}</span>
                  </div>
                )}
              </div>
            ) : (
              <div className="text-[11px] text-zinc-500">
                {detection.attack_label || (isAnomalous ? 'Anomalous Behavior' : 'Normal Baseline')}
              </div>
            )}
          </div>

          {/* 6. SOURCE */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm flex items-center justify-between">
            <span className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase">
              SOURCE
            </span>
            <span className="text-emerald-400 font-bold px-2.5 py-0.5 rounded bg-emerald-950/30 border border-emerald-900/80">
              {detection.source_type || 'LIVE'}
            </span>
          </div>

          {/* 7. MODEL */}
          <div className="border border-[#27272A] bg-zinc-950/70 p-3.5 rounded-sm flex items-center justify-between">
            <span className="text-[10px] text-zinc-500 font-semibold tracking-wider uppercase">
              MODEL
            </span>
            <span className="text-zinc-200 font-bold">
              {detection.model_version || 'iso_forest_v1'}
            </span>
          </div>

          {/* 8. Technical Details (Collapsible) */}
          <div className="border border-[#27272A] bg-zinc-950/50 rounded-sm">
            <button
              onClick={() => setShowTechnicalDetails(!showTechnicalDetails)}
              className="w-full flex items-center justify-between px-3.5 py-2.5 text-zinc-400 hover:text-zinc-200 transition-colors"
            >
              <span className="text-[11px] font-semibold text-zinc-400 flex items-center space-x-1.5">
                <Activity className="w-3.5 h-3.5 text-zinc-500" />
                <span>Technical Details</span>
              </span>
              {showTechnicalDetails ? (
                <ChevronDown className="w-3.5 h-3.5 text-zinc-500" />
              ) : (
                <ChevronRight className="w-3.5 h-3.5 text-zinc-500" />
              )}
            </button>

            {showTechnicalDetails && (
              <div className="px-3.5 pb-3.5 pt-1 border-t border-zinc-900 space-y-1.5 text-[11px] text-zinc-400">
                <div className="flex justify-between">
                  <span className="text-zinc-500">Event ID:</span>
                  <span className="text-zinc-300 font-mono text-[10px] truncate max-w-[280px]" title={detection.event_id}>
                    {detection.event_id}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Detection ID:</span>
                  <span className="text-zinc-300 font-mono text-[10px] truncate max-w-[280px]" title={detection.id}>
                    {detection.id}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Traffic Scope:</span>
                  <span className="text-zinc-200">{detection.traffic_scope}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Packets / Sec:</span>
                  <span className="text-zinc-200">
                    {(detection.packet_count / durationSec).toFixed(1)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Bytes / Sec:</span>
                  <span className="text-zinc-200">
                    {formatBytes(detection.byte_count / durationSec)}/s
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Model Prediction Flag:</span>
                  <span className="text-zinc-200">{detection.model_prediction} ({detection.model_prediction === -1 ? 'Outlier' : 'Inlier'})</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Calibration Version:</span>
                  <span className="text-emerald-400">{detection.calibration_version}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Timestamp:</span>
                  <span className="text-zinc-300">
                    {detection.timestamp ? new Date(detection.timestamp).toLocaleString() : 'N/A'}
                  </span>
                </div>
              </div>
            )}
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
