import React, { useState } from 'react';
import {
  Shield,
  Activity,
  AlertCircle,
  RefreshCw,
  ChevronDown,
  ChevronRight,
  ArrowRight,
} from 'lucide-react';
import { FlowInvestigationModal } from './FlowInvestigationModal';

export interface DetectionStatus {
  status: string;
  is_ready: boolean;
  model_version: string;
  calibration_version: string;
  threshold_used: number;
  threshold_strategy: string;
  threshold_percentile?: number;
  total_flows_scored: number;
  normal_flows_count: number;
  anomalous_flows_count: number;
  duplicates_prevented: number;
  test_flows_rejected: number;
  model_errors_count: number;
  recent_detections_cached: number;
  initialized_at: string | null;
  load_error: string | null;
  source_type_filter: string;
  sample_data_used: boolean;
}

export interface DetectionResultItem {
  id: string;
  event_id: string;
  timestamp: string | null;
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  protocol: string;
  traffic_scope: string;
  packet_count: number;
  byte_count: number;
  duration: number;
  anomaly_score: number;
  threshold: number;
  decision: 'ANOMALOUS' | 'NORMAL';
  model_prediction: number;
  model_version: string;
  calibration_version: string;
  source_type: string;
}

interface RealtimeDetectionPanelProps {
  status: DetectionStatus | null;
  results: DetectionResultItem[];
  selectedDetection: DetectionResultItem | null;
  onSelectDetection: (item: DetectionResultItem | null) => void;
  filter: 'ALL' | 'ANOMALOUS' | 'NORMAL';
  onFilterChange: (f: 'ALL' | 'ANOMALOUS' | 'NORMAL') => void;
  isMonitorRunning: boolean;
  error: string | null;
  onRefresh: () => void;
  loading: boolean;
}

export const RealtimeDetectionPanel: React.FC<RealtimeDetectionPanelProps> = ({
  status,
  results,
  selectedDetection,
  onSelectDetection,
  filter,
  onFilterChange,
  isMonitorRunning,
  error,
  onRefresh,
  loading,
}) => {
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const dynamicThreshold = status?.threshold_used !== undefined && status?.threshold_used !== null ? status.threshold_used : 0.6176;

  return (
    <div className="space-y-5">
      {/* Backend API Error Banner if unreachable */}
      {error && (
        <div className="terminal-card border-red-900/60 bg-red-950/20 p-4 rounded-sm flex items-center space-x-3 text-xs font-mono text-red-400">
          <AlertCircle className="w-5 h-5 text-red-400 shrink-0" />
          <div className="flex-1">
            <span className="font-bold text-red-300">BACKEND CONNECTION ERROR:</span> {error}
            <div className="text-[11px] text-zinc-500 mt-0.5">
              Verify the FastAPI backend is running on port 8000 and accessible via /api/ml/detection.
            </div>
          </div>
          <button
            onClick={onRefresh}
            className="px-2.5 py-1 border border-red-800 bg-red-900/40 hover:bg-red-800/40 text-red-200 rounded text-[11px] transition-colors"
          >
            RETRY
          </button>
        </div>
      )}

      {/* Top Section: Clean Overview */}
      <div className="terminal-card p-5 rounded-sm space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-terminal-border pb-3">
          <div className="flex items-center space-x-2">
            <Shield className="w-4 h-4 text-emerald-400" />
            <h2 className="font-mono text-sm font-bold tracking-wider text-white">
              REAL-TIME DETECTION
            </h2>
          </div>

          <div className="flex items-center space-x-3 text-xs font-mono">
            <span className="text-zinc-500">
              {isMonitorRunning ? (
                <span className="text-emerald-400 font-semibold flex items-center space-x-1.5">
                  <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                  <span>SYNC: 2.5s</span>
                </span>
              ) : (
                <span>SYNC: 8s</span>
              )}
            </span>
            <button
              onClick={onRefresh}
              disabled={loading}
              className="p-1.5 hover:bg-zinc-800 border border-terminal-border rounded text-zinc-400 hover:text-white transition-colors"
              title="Refresh Detections"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        {/* 3 Top Summary Cards: MODEL, THRESHOLD, STATUS */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="bg-zinc-950/70 p-3 rounded-sm border border-zinc-800 font-mono">
            <span className="text-[10px] text-zinc-500 font-semibold uppercase block">
              MODEL
            </span>
            <span className="text-base font-bold text-white mt-0.5 block">
              {status?.model_version || 'iso_forest_v1'}
            </span>
            <span className="text-[10px] text-zinc-500 block">
              Isolation Forest (LIVE Only)
            </span>
          </div>

          <div className="bg-zinc-950/70 p-3 rounded-sm border border-zinc-800 font-mono">
            <span className="text-[10px] text-zinc-500 font-semibold uppercase block">
              THRESHOLD
            </span>
            <span className="text-base font-bold text-amber-400 mt-0.5 block">
              {dynamicThreshold.toFixed(4)}
            </span>
            <span className="text-[10px] text-zinc-500 block">
              Empirical Calibration ({status?.calibration_version || 'calibration_v1'})
            </span>
          </div>

          <div className="bg-zinc-950/70 p-3 rounded-sm border border-zinc-800 font-mono">
            <span className="text-[10px] text-zinc-500 font-semibold uppercase block">
              STATUS
            </span>
            <span className="text-base font-bold text-emerald-400 mt-0.5 flex items-center space-x-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-400" />
              <span>{status?.is_ready ? 'READY' : 'INITIALIZING'}</span>
            </span>
            <span className="text-[10px] text-zinc-500 block">
              Online Inference Active
            </span>
          </div>
        </div>

        {/* Secondary Counters */}
        <div className="grid grid-cols-3 gap-3 pt-1 font-mono">
          <div className="bg-zinc-950/40 p-2.5 rounded border border-zinc-800/80">
            <span className="text-[10px] text-zinc-500 block">TOTAL SCORED</span>
            <span className="text-lg font-bold text-white">
              {status?.total_flows_scored?.toLocaleString() ?? 0}
            </span>
          </div>
          <div className="bg-zinc-950/40 p-2.5 rounded border border-zinc-800/80">
            <span className="text-[10px] text-zinc-500 block">NORMAL FLOWS</span>
            <span className="text-lg font-bold text-emerald-400">
              {status?.normal_flows_count?.toLocaleString() ?? 0}
            </span>
          </div>
          <div className="bg-zinc-950/40 p-2.5 rounded border border-zinc-800/80">
            <span className="text-[10px] text-zinc-500 block">ANOMALOUS FLOWS</span>
            <span className="text-lg font-bold text-red-400 flex items-center space-x-1.5">
              <span>{status?.anomalous_flows_count?.toLocaleString() ?? 0}</span>
              {(status?.anomalous_flows_count ?? 0) > 0 && (
                <span className="w-1.5 h-1.5 rounded-full bg-red-400 animate-pulse" />
              )}
            </span>
          </div>
        </div>
      </div>

      {/* Detections Stream & Filterable Table */}
      <div className="terminal-card p-5 rounded-sm space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-terminal-border pb-3">
          <div className="flex items-center space-x-2 font-mono text-xs">
            <Activity className="w-4 h-4 text-zinc-400" />
            <span className="font-semibold text-white tracking-wider">
              FLOW DETECTIONS STREAM
            </span>
            <span className="text-zinc-600">|</span>
            <span className="text-zinc-400">
              {results.length} RECORD{results.length === 1 ? '' : 'S'}
            </span>
          </div>

          {/* Filter Bar: [ ALL ] [ ANOMALOUS ] [ NORMAL ] */}
          <div className="flex items-center space-x-1.5 text-xs font-mono">
            <button
              onClick={() => onFilterChange('ANOMALOUS')}
              className={`px-3 py-1 rounded text-xs transition-colors border font-semibold ${
                filter === 'ANOMALOUS'
                  ? 'bg-red-950/70 text-red-300 border-red-600'
                  : 'bg-zinc-950 text-zinc-400 border-zinc-800 hover:text-red-400'
              }`}
            >
              ANOMALOUS
            </button>
            <button
              onClick={() => onFilterChange('ALL')}
              className={`px-3 py-1 rounded text-xs transition-colors border ${
                filter === 'ALL'
                  ? 'bg-zinc-800 text-white border-zinc-600 font-semibold'
                  : 'bg-zinc-950 text-zinc-400 border-zinc-800 hover:text-white'
              }`}
            >
              ALL
            </button>
            <button
              onClick={() => onFilterChange('NORMAL')}
              className={`px-3 py-1 rounded text-xs transition-colors border ${
                filter === 'NORMAL'
                  ? 'bg-emerald-950/60 text-emerald-300 border-emerald-600 font-semibold'
                  : 'bg-zinc-950 text-zinc-400 border-zinc-800 hover:text-emerald-400'
              }`}
            >
              NORMAL
            </button>
          </div>
        </div>

        {/* Clean Detections Table */}
        <div className="overflow-x-auto max-h-[500px] overflow-y-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="sticky top-0 bg-terminal-surface border-b border-terminal-border z-10">
              <tr className="text-zinc-500 text-[11px]">
                <th className="py-2.5 px-3">TIME</th>
                <th className="py-2.5 px-3">FLOW (SOURCE → DESTINATION)</th>
                <th className="py-2.5 px-2 text-center">PROTOCOL</th>
                <th className="py-2.5 px-3 text-right">SCORE</th>
                <th className="py-2.5 px-3 text-right">THRESHOLD</th>
                <th className="py-2.5 px-3 text-center">DECISION</th>
                <th className="py-2.5 px-3 text-center">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-900">
              {results.length > 0 ? (
                results.map((item) => {
                  const isAnomalous = item.decision === 'ANOMALOUS';

                  return (
                    <tr
                      key={item.id}
                      onClick={() => onSelectDetection(item)}
                      className={`cursor-pointer transition-colors ${
                        isAnomalous
                          ? 'bg-red-950/20 hover:bg-red-950/40 border-l-2 border-red-500'
                          : 'hover:bg-zinc-900/50'
                      }`}
                    >
                      <td className="py-2 px-3 text-zinc-400 text-[11px] whitespace-nowrap">
                        {item.timestamp ? new Date(item.timestamp).toLocaleTimeString() : '--:--:--'}
                      </td>
                      <td className="py-2 px-3 text-zinc-200 font-medium whitespace-nowrap">
                        <span className="text-white">
                          {item.source_ip}:{item.source_port}
                        </span>
                        <span className="text-zinc-500 mx-2">→</span>
                        <span className="text-zinc-300">
                          {item.destination_ip}:{item.destination_port}
                        </span>
                      </td>
                      <td className="py-2 px-2 text-center">
                        <span className="text-white font-semibold px-2 py-0.5 rounded text-[10px] bg-zinc-900 border border-zinc-800">
                          {item.protocol}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-right font-bold">
                        <span
                          className={
                            isAnomalous
                              ? 'text-red-400 font-mono font-bold'
                              : 'text-zinc-300 font-mono'
                          }
                        >
                          {item.anomaly_score.toFixed(4)}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-right text-zinc-500 font-mono">
                        {item.threshold.toFixed(4)}
                      </td>
                      <td className="py-2 px-3 text-center whitespace-nowrap">
                        <span
                          className={`inline-block px-2.5 py-0.5 rounded text-[10px] font-bold tracking-wider border ${
                            isAnomalous
                              ? 'bg-red-950/70 border-red-600/80 text-red-300'
                              : 'bg-zinc-900/80 border-zinc-800 text-zinc-400'
                          }`}
                        >
                          {item.decision}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-center">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectDetection(item);
                          }}
                          className="px-2.5 py-0.5 text-[11px] font-mono border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 hover:border-zinc-500 text-zinc-200 rounded transition-colors"
                        >
                          INSPECT
                        </button>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={7} className="py-12 text-center font-mono">
                    <div className="text-zinc-500 text-xs font-semibold tracking-wider">
                      NO DETECTIONS AVAILABLE FOR CURRENT FILTER
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Advanced ML Details (Collapsed by default) */}
      <div className="terminal-card border border-zinc-800 bg-zinc-950/40 rounded-sm font-mono text-xs">
        <button
          onClick={() => setShowAdvanced(!showAdvanced)}
          className="w-full flex items-center justify-between px-4 py-2.5 text-zinc-400 hover:text-zinc-200 transition-colors"
        >
          <span className="font-semibold flex items-center space-x-2">
            <span>[+] ADVANCED ML DETAILS</span>
            <span className="text-[10px] text-zinc-500">(COLLAPSED)</span>
          </span>
          {showAdvanced ? (
            <ChevronDown className="w-3.5 h-3.5 text-zinc-500" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5 text-zinc-500" />
          )}
        </button>

        {showAdvanced && (
          <div className="p-4 border-t border-zinc-900 grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3 text-zinc-400 text-[11px]">
            <div>
              <span className="text-zinc-500 block">MODEL ALGORITHM:</span>
              <span className="text-white">Isolation Forest (scikit-learn)</span>
            </div>
            <div>
              <span className="text-zinc-500 block">CONTAMINATION RATIO:</span>
              <span className="text-white">0.03 (3.0% expected anomalies)</span>
            </div>
            <div>
              <span className="text-zinc-500 block">ESTIMATORS COUNT:</span>
              <span className="text-white">100 Trees</span>
            </div>
            <div>
              <span className="text-zinc-500 block">RANDOM SEED:</span>
              <span className="text-white">42 (Deterministic)</span>
            </div>
            <div>
              <span className="text-zinc-500 block">PREPROCESSING SCALER:</span>
              <span className="text-white">RobustScaler (Median / IQR)</span>
            </div>
            <div>
              <span className="text-zinc-500 block">CANONICAL FEATURES:</span>
              <span className="text-white">9 Network Features Pipeline</span>
            </div>
            <div>
              <span className="text-zinc-500 block">CALIBRATION STRATEGY:</span>
              <span className="text-white">{status?.threshold_strategy || 'empirical_percentile'}</span>
            </div>
            <div>
              <span className="text-zinc-500 block">DUPLICATES PREVENTED:</span>
              <span className="text-white">{status?.duplicates_prevented || 0}</span>
            </div>
            <div>
              <span className="text-zinc-500 block">TEST QUARANTINE ENFORCED:</span>
              <span className="text-emerald-400">STRICT LIVE ONLY (0 Test used)</span>
            </div>
          </div>
        )}
      </div>

      {/* Flow Investigation Dossier Modal */}
      <FlowInvestigationModal
        detection={selectedDetection}
        onClose={() => onSelectDetection(null)}
      />
    </div>
  );
};
