import React, { useState } from 'react';
import {
  Shield,
  Activity,
  AlertCircle,
  RefreshCw,
  ChevronDown,
  ChevronRight,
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
  severity?: string;
  status?: string;
  alert_status?: string;
  packets_per_sec?: number;
  bytes_per_sec?: number;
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
  sessionScope?: 'CURRENT' | 'ALL';
  onSessionScopeChange?: (s: 'CURRENT' | 'ALL') => void;
  sessionInfo?: any;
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
  sessionScope = 'CURRENT',
  onSessionScopeChange,
  sessionInfo,
}) => {
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const dynamicThreshold = status?.threshold_used !== undefined && status?.threshold_used !== null ? status.threshold_used : 0.6176;

  return (
    <div className="space-y-5 font-mono">
      {/* Session Isolation Banner (Phase 14 Section 13) */}
      <div className="terminal-card p-4 rounded-sm border-l-4 border-l-emerald-500 bg-zinc-950/80 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono">
          <div>
            <span className="text-[10px] text-zinc-500 uppercase block font-semibold">SESSION START</span>
            <span className="text-white font-bold text-sm block mt-0.5">
              {sessionInfo?.started_at ? new Date(sessionInfo.started_at).toLocaleTimeString() : '--:--:--'}
            </span>
          </div>
          <div>
            <span className="text-[10px] text-zinc-500 uppercase block font-semibold">SESSION STATUS</span>
            <span className={`font-bold text-sm block mt-0.5 ${sessionInfo?.status === 'RUNNING' ? 'text-emerald-400 animate-pulse' : 'text-zinc-400'}`}>
              {sessionInfo?.status || (isMonitorRunning ? 'RUNNING' : 'STOPPED')}
            </span>
          </div>
          <div>
            <span className="text-[10px] text-zinc-500 uppercase block font-semibold">SESSION FLOWS</span>
            <span className="text-white font-bold text-sm block mt-0.5">
              {(sessionInfo?.flow_count ?? 0).toLocaleString()}
            </span>
          </div>
          <div>
            <span className="text-[10px] text-zinc-500 uppercase block font-semibold">SESSION ANOMALIES</span>
            <span className="text-red-400 font-bold text-sm block mt-0.5">
              {(sessionInfo?.anomalous_count ?? 0).toLocaleString()}
            </span>
          </div>
        </div>

        {/* Scope Selector: CURRENT SESSION vs ALL HISTORICAL LIVE */}
        {onSessionScopeChange && (
          <div className="flex items-center space-x-1.5 self-start md:self-auto text-xs">
            <button
              onClick={() => onSessionScopeChange('CURRENT')}
              className={`px-3 py-1.5 rounded text-xs transition-colors border font-semibold ${
                sessionScope === 'CURRENT'
                  ? 'bg-emerald-950/80 text-emerald-300 border-emerald-600'
                  : 'bg-zinc-900 text-zinc-400 border-zinc-800 hover:text-white'
              }`}
            >
              ● CURRENT SESSION
            </button>
            <button
              onClick={() => onSessionScopeChange('ALL')}
              className={`px-3 py-1.5 rounded text-xs transition-colors border font-semibold ${
                sessionScope === 'ALL'
                  ? 'bg-zinc-800 text-white border-zinc-600'
                  : 'bg-zinc-900 text-zinc-400 border-zinc-800 hover:text-white'
              }`}
            >
              ALL HISTORICAL LIVE
            </button>
          </div>
        )}
      </div>

      {/* Backend API Error Banner if unreachable */}
      {error && (
        <div className="terminal-card border-red-900/60 bg-red-950/20 p-4 rounded-sm flex items-center space-x-3 text-xs text-red-400">
          <AlertCircle className="w-5 h-5 text-red-400 shrink-0" />
          <div className="flex-1">
            <span className="font-bold text-red-300">BACKEND CONNECTION ERROR:</span> {error}
            <div className="text-[11px] text-zinc-500 mt-0.5">
              Verify the FastAPI backend is running on port 8000.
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

      {/* Top Section: Model Parameters & Live Monitor Status */}
      <div className="terminal-card p-5 rounded-sm space-y-4">
        <div className="flex items-center justify-between border-b border-[#27272A] pb-3">
          <div className="flex items-center space-x-2">
            <Shield className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-bold tracking-wider text-white">
              REAL-TIME DETECTION
            </h2>
          </div>

          <div className="flex items-center space-x-3 text-xs">
            <span className="text-zinc-500">
              STATUS: <span className={status?.is_ready ? 'text-emerald-400 font-bold' : 'text-zinc-400'}>
                {status?.is_ready ? 'READY' : 'OFFLINE'}
              </span>
            </span>
            <button
              onClick={onRefresh}
              disabled={loading}
              className="p-1.5 hover:bg-zinc-800 border border-[#27272A] rounded text-zinc-400 hover:text-white transition-colors"
              title="Refresh"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        {/* 4 Cards: Model, Calibration, Threshold, Live Monitor */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          <div className="bg-zinc-950/70 p-3 rounded-sm border border-[#27272A]">
            <span className="text-[10px] text-zinc-500 uppercase block">MODEL</span>
            <span className="text-sm font-bold text-white mt-1 block">
              {status?.model_version || 'iso_forest_v1'}
            </span>
          </div>

          <div className="bg-zinc-950/70 p-3 rounded-sm border border-[#27272A]">
            <span className="text-[10px] text-zinc-500 uppercase block">CALIBRATION</span>
            <span className="text-sm font-bold text-white mt-1 block">
              {status?.calibration_version || 'calibration_v1'}
            </span>
          </div>

          <div className="bg-zinc-950/70 p-3 rounded-sm border border-[#27272A]">
            <span className="text-[10px] text-zinc-500 uppercase block">THRESHOLD</span>
            <span className="text-sm font-bold text-amber-400 mt-1 block">
              {dynamicThreshold.toFixed(4)}
            </span>
          </div>

          <div className="bg-zinc-950/70 p-3 rounded-sm border border-[#27272A]">
            <span className="text-[10px] text-zinc-500 uppercase block">LIVE MONITOR</span>
            <span className={`text-sm font-bold mt-1 block ${isMonitorRunning ? 'text-emerald-400' : 'text-zinc-400'}`}>
              {isMonitorRunning ? 'RUNNING' : 'STOPPED'}
            </span>
          </div>
        </div>

        {/* Scored Counters */}
        <div className="grid grid-cols-3 gap-3 pt-1 text-xs">
          <div className="bg-zinc-950/40 p-3 rounded border border-zinc-800">
            <span className="text-[10px] text-zinc-500 uppercase block">TOTAL SCORED FLOWS</span>
            <span className="text-xl font-bold text-white mt-0.5 block">
              {(status?.total_flows_scored ?? 0).toLocaleString()}
            </span>
          </div>

          <div className="bg-zinc-950/40 p-3 rounded border border-zinc-800">
            <span className="text-[10px] text-zinc-500 uppercase block">NORMAL FLOWS</span>
            <span className="text-xl font-bold text-emerald-400 mt-0.5 block">
              {(status?.normal_flows_count ?? 0).toLocaleString()}
            </span>
          </div>

          <div className="bg-zinc-950/40 p-3 rounded border border-zinc-800">
            <span className="text-[10px] text-zinc-500 uppercase block">ANOMALOUS FLOWS</span>
            <span className="text-xl font-bold text-red-400 mt-0.5 block">
              {(status?.anomalous_flows_count ?? 0).toLocaleString()}
            </span>
          </div>
        </div>
      </div>

      {/* Detections Stream & Filterable Table */}
      <div className="terminal-card p-5 rounded-sm space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#27272A] pb-3">
          <div className="flex items-center space-x-2 text-xs">
            <Activity className="w-4 h-4 text-zinc-400" />
            <span className="font-semibold text-white tracking-wider uppercase">
              FLOW DETECTIONS STREAM
            </span>
            <span className="text-zinc-600">|</span>
            <span className="text-zinc-400">
              {results.length} RECORD{results.length === 1 ? '' : 'S'}
            </span>
          </div>

          {/* Filters: [ALL] [ANOMALOUS] [NORMAL] */}
          <div className="flex items-center space-x-1.5 text-xs">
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

        {/* Clean Detections Table: TIME | SOURCE | DESTINATION | PROTOCOL | SCORE | THRESHOLD | DECISION | ACTION */}
        <div className="overflow-x-auto max-h-[500px] overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-terminal-surface border-b border-[#27272A] z-10">
              <tr className="text-zinc-500 text-[11px]">
                <th className="py-2.5 px-3">TIME</th>
                <th className="py-2.5 px-3">SOURCE</th>
                <th className="py-2.5 px-3">DESTINATION</th>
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
                      className={`hover:bg-zinc-900/50 transition-colors ${
                        isAnomalous ? 'bg-red-950/10' : ''
                      }`}
                    >
                      <td className="py-2 px-3 text-zinc-400 text-[11px] whitespace-nowrap">
                        {item.timestamp ? new Date(item.timestamp).toLocaleTimeString() : '--:--:--'}
                      </td>
                      <td className="py-2 px-3 text-white font-medium whitespace-nowrap">
                        {item.source_ip}:{item.source_port}
                      </td>
                      <td className="py-2 px-3 text-zinc-300 whitespace-nowrap">
                        {item.destination_ip}:{item.destination_port}
                      </td>
                      <td className="py-2 px-2 text-center">
                        <span className="text-white px-2 py-0.5 rounded text-[10px] bg-zinc-900 border border-zinc-800">
                          {item.protocol}
                        </span>
                      </td>
                      <td className={`py-2 px-3 text-right font-bold ${isAnomalous ? 'text-red-400' : 'text-zinc-300'}`}>
                        {item.anomaly_score.toFixed(4)}
                      </td>
                      <td className="py-2 px-3 text-right text-zinc-500">
                        {item.threshold.toFixed(4)}
                      </td>
                      <td className="py-2 px-3 text-center whitespace-nowrap">
                        <span
                          className={`inline-block px-2.5 py-0.5 rounded text-[10px] font-bold tracking-wider border ${
                            isAnomalous
                              ? 'bg-red-950/70 border-red-600 text-red-300'
                              : 'bg-zinc-900/80 border-zinc-800 text-zinc-400'
                          }`}
                        >
                          {item.decision}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-center">
                        <button
                          onClick={() => onSelectDetection(item)}
                          className="px-2.5 py-0.5 text-[11px] border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 hover:border-zinc-500 text-zinc-200 rounded transition-colors"
                        >
                          INSPECT
                        </button>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-zinc-500">
                    NO DETECTIONS AVAILABLE FOR CURRENT FILTER
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Advanced ML Details (Collapsed by default) */}
      <div className="terminal-card border border-[#27272A] bg-zinc-950/40 rounded-sm text-xs">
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
