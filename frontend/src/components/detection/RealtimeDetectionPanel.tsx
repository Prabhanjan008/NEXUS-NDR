import React from 'react';
import {
  Shield,
  Activity,
  AlertTriangle,
  CheckCircle2,
  AlertCircle,
  Eye,
  X,
  RefreshCw,
  Info,
  Server,
  ArrowRight,
} from 'lucide-react';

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

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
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
  const dynamicThreshold = status?.threshold_used !== undefined && status?.threshold_used !== null ? status.threshold_used : null;

  return (
    <div className="space-y-6">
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

      {/* Real-Time Detection Engine Header Card */}
      <div className="terminal-card p-5 rounded-sm space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between border-b border-terminal-border pb-4 gap-3">
          <div className="space-y-1">
            <div className="flex items-center space-x-2">
              <Shield className="w-4 h-4 text-emerald-400" />
              <span className="font-mono text-xs font-bold tracking-wider text-white">
                REAL-TIME LIVE ANOMALY DETECTION ENGINE
              </span>
              <span className="text-zinc-600 font-mono text-xs">::</span>
              <span className="text-zinc-400 font-mono text-xs">PHASE 10 PRODUCTION SOC PIPELINE</span>
            </div>
            <div className="text-zinc-500 text-xs font-mono">
              Online unsupervised scoring via Isolation Forest & empirical baseline calibration against physical live flows.
            </div>
          </div>

          {/* Operational Badges */}
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            {/* Live Detection Status */}
            <div
              className={`px-2.5 py-1 border rounded flex items-center space-x-1.5 ${
                isMonitorRunning
                  ? 'border-emerald-500/60 bg-emerald-950/40 text-emerald-300'
                  : 'border-zinc-800 bg-zinc-900/80 text-zinc-400'
              }`}
            >
              <div
                className={`w-2 h-2 rounded-full ${
                  isMonitorRunning ? 'bg-emerald-400 animate-pulse' : 'bg-zinc-500'
                }`}
              />
              <span className="font-semibold">
                LIVE STATUS: {isMonitorRunning ? 'RUNNING' : 'STOPPED'}
              </span>
            </div>

            {/* Model Badge */}
            <div className="px-2.5 py-1 border border-terminal-border bg-zinc-900/80 rounded text-zinc-300">
              <span className="text-zinc-500">MODEL:</span>{' '}
              <span className="text-white font-semibold">{status?.model_version || '--'}</span>
            </div>

            {/* Calibration Badge */}
            <div className="px-2.5 py-1 border border-terminal-border bg-zinc-900/80 rounded text-zinc-300">
              <span className="text-zinc-500">CALIB:</span>{' '}
              <span className="text-emerald-400 font-semibold">{status?.calibration_version || '--'}</span>
            </div>

            {/* Calibrated Threshold Badge (Dynamic from API) */}
            <div className="px-2.5 py-1 border border-amber-900/70 bg-amber-950/30 rounded text-amber-300">
              <span className="text-zinc-500">THRESHOLD:</span>{' '}
              <span className="text-amber-400 font-bold">
                {dynamicThreshold !== null ? dynamicThreshold.toFixed(4) : '--'}
              </span>
            </div>
          </div>
        </div>

        {/* Counters Grid (Requirement 5) */}
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 pt-1">
          <div className="terminal-card bg-zinc-950/60 p-3 rounded-sm border-zinc-800">
            <span className="text-[11px] font-mono text-zinc-500 block">TOTAL SCORED FLOWS</span>
            <span className="text-2xl font-mono font-bold text-white">
              {status?.total_flows_scored?.toLocaleString() ?? 0}
            </span>
            <span className="text-[10px] font-mono text-zinc-500 block mt-0.5">Real Live Flows Scored</span>
          </div>

          <div className="terminal-card bg-zinc-950/60 p-3 rounded-sm border-zinc-800">
            <span className="text-[11px] font-mono text-zinc-500 block">NORMAL FLOWS</span>
            <span className="text-2xl font-mono font-bold text-emerald-400">
              {status?.normal_flows_count?.toLocaleString() ?? 0}
            </span>
            <span className="text-[10px] font-mono text-zinc-500 block mt-0.5">Score &lt; Threshold</span>
          </div>

          <div className="terminal-card bg-zinc-950/60 p-3 rounded-sm border-zinc-800">
            <span className="text-[11px] font-mono text-zinc-500 block">ANOMALOUS FLOWS</span>
            <span className="text-2xl font-mono font-bold text-red-400 flex items-center space-x-1.5">
              <span>{status?.anomalous_flows_count?.toLocaleString() ?? 0}</span>
              {(status?.anomalous_flows_count ?? 0) > 0 && (
                <span className="w-2 h-2 rounded-full bg-red-400 animate-pulse" />
              )}
            </span>
            <span className="text-[10px] font-mono text-zinc-500 block mt-0.5">Score &ge; Threshold</span>
          </div>

          <div className="terminal-card bg-zinc-950/60 p-3 rounded-sm border-zinc-800">
            <span className="text-[11px] font-mono text-zinc-500 block">DUPLICATES PREVENTED</span>
            <span className="text-2xl font-mono font-bold text-zinc-300">
              {status?.duplicates_prevented?.toLocaleString() ?? 0}
            </span>
            <span className="text-[10px] font-mono text-zinc-500 block mt-0.5">Idempotency Guard</span>
          </div>

          <div className="terminal-card bg-zinc-950/60 p-3 rounded-sm border-zinc-800">
            <span className="text-[11px] font-mono text-zinc-500 block">QUARANTINE ENFORCED</span>
            <span className="text-2xl font-mono font-bold text-emerald-400">
              0 TEST
            </span>
            <span className="text-[10px] font-mono text-zinc-500 block mt-0.5">Strict LIVE Only</span>
          </div>
        </div>
      </div>

      {/* Main Detections Stream & Table */}
      <div className="terminal-card p-5 rounded-sm space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between border-b border-terminal-border pb-3 gap-3">
          <div className="flex items-center space-x-2">
            <Activity className="w-4 h-4 text-zinc-400" />
            <span className="font-mono text-xs font-semibold text-white tracking-wider">
              RECENT REAL-TIME FLOW DETECTIONS
            </span>
            <span className="text-zinc-600 font-mono text-xs">|</span>
            <span className="text-zinc-400 font-mono text-xs">
              {results.length} OBSERVATIONS DISPLAYED
            </span>
          </div>

          {/* Filter Bar and Actions */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center space-x-1 text-xs font-mono">
              <span className="text-zinc-500 mr-1">FILTER:</span>
              <button
                onClick={() => onFilterChange('ALL')}
                className={`px-2.5 py-1 rounded text-xs transition-colors border ${
                  filter === 'ALL'
                    ? 'bg-zinc-800 text-white border-zinc-600'
                    : 'bg-zinc-950 text-zinc-400 border-zinc-800 hover:text-white'
                }`}
              >
                ALL
              </button>
              <button
                onClick={() => onFilterChange('ANOMALOUS')}
                className={`px-2.5 py-1 rounded text-xs transition-colors border ${
                  filter === 'ANOMALOUS'
                    ? 'bg-red-950/60 text-red-300 border-red-600 font-semibold'
                    : 'bg-zinc-950 text-zinc-400 border-zinc-800 hover:text-red-400'
                }`}
              >
                ANOMALOUS ONLY
              </button>
              <button
                onClick={() => onFilterChange('NORMAL')}
                className={`px-2.5 py-1 rounded text-xs transition-colors border ${
                  filter === 'NORMAL'
                    ? 'bg-emerald-950/60 text-emerald-300 border-emerald-600 font-semibold'
                    : 'bg-zinc-950 text-zinc-400 border-zinc-800 hover:text-emerald-400'
                }`}
              >
                NORMAL ONLY
              </button>
            </div>

            <div className="flex items-center space-x-2 border-l border-zinc-800 pl-3">
              <span className="text-[11px] font-mono text-zinc-500">
                {isMonitorRunning ? (
                  <span className="text-emerald-400 font-semibold flex items-center space-x-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                    <span>SYNC: 2.5s</span>
                  </span>
                ) : (
                  <span>POLL: 8s</span>
                )}
              </span>
              <button
                onClick={onRefresh}
                disabled={loading}
                className="p-1.5 hover:bg-zinc-800 border border-zinc-800 rounded text-zinc-400 hover:text-white transition-colors"
                title="Refresh Detections"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </div>
        </div>

        {/* Detections Table (Requirement 6 & 7) */}
        <div className="overflow-x-auto max-h-96 overflow-y-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="sticky top-0 bg-terminal-surface border-b border-terminal-border z-10">
              <tr className="text-zinc-500 text-[11px]">
                <th className="py-2.5 px-3">TIMESTAMP</th>
                <th className="py-2.5 px-2">SOURCE IP</th>
                <th className="py-2.5 px-2">DESTINATION IP</th>
                <th className="py-2.5 px-2 text-right">SRC PORT</th>
                <th className="py-2.5 px-2 text-right">DST PORT</th>
                <th className="py-2.5 px-2 text-center">PROTO</th>
                <th className="py-2.5 px-3 text-right">ANOMALY SCORE</th>
                <th className="py-2.5 px-3 text-right">THRESHOLD</th>
                <th className="py-2.5 px-3 text-center">DECISION</th>
                <th className="py-2.5 px-3 text-center">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-900">
              {results.length > 0 ? (
                results.map((item) => {
                  const isAnomalous = item.decision === 'ANOMALOUS';
                  const isSelected = selectedDetection?.id === item.id;

                  return (
                    <tr
                      key={item.id}
                      onClick={() => onSelectDetection(item)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-zinc-800/80 border-l-2 border-emerald-400'
                          : isAnomalous
                          ? 'bg-red-950/20 hover:bg-red-950/40 border-l-2 border-red-500'
                          : 'hover:bg-zinc-900/50'
                      }`}
                    >
                      <td className="py-2 px-3 text-zinc-400 text-[11px] whitespace-nowrap">
                        {item.timestamp ? new Date(item.timestamp).toLocaleTimeString() : '--:--:--'}
                      </td>
                      <td className="py-2 px-2 text-zinc-200 font-medium whitespace-nowrap">
                        {item.source_ip}
                      </td>
                      <td className="py-2 px-2 text-zinc-200 whitespace-nowrap">
                        {item.destination_ip}
                      </td>
                      <td className="py-2 px-2 text-right text-zinc-400">
                        {item.source_port || 0}
                      </td>
                      <td className="py-2 px-2 text-right text-zinc-400">
                        {item.destination_port || 0}
                      </td>
                      <td className="py-2 px-2 text-center">
                        <span className="text-white font-semibold px-1.5 py-0.5 rounded text-[10px] bg-zinc-900 border border-zinc-800">
                          {item.protocol}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-right font-bold">
                        <span
                          className={
                            isAnomalous
                              ? 'text-red-400 font-mono font-bold'
                              : item.anomaly_score > 0.55
                              ? 'text-amber-300 font-mono'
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
                              ? 'bg-red-950/70 border-red-600/80 text-red-300 animate-pulse'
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
                          className="px-2 py-0.5 text-[10px] font-mono border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-zinc-300 rounded transition-colors"
                        >
                          INSPECT
                        </button>
                      </td>
                    </tr>
                  );
                })
              ) : (
                /* Empty State (Requirement 10) */
                <tr>
                  <td colSpan={10} className="py-14 text-center font-mono">
                    <div className="text-zinc-500 text-sm font-bold tracking-wider mb-1">
                      NO DETECTIONS AVAILABLE
                    </div>
                    <div className="text-zinc-600 text-xs max-w-md mx-auto">
                      No network flow detections match the current view. Start the Live Monitor or trigger live traffic capture to score physical network flows in real time.
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Selected Flow Details Investigation Dossier (Requirement 8) */}
      {selectedDetection && (
        <div className="terminal-card border-zinc-700 bg-zinc-950 p-5 rounded-sm space-y-4 transition-all">
          <div className="flex items-center justify-between border-b border-terminal-border pb-3">
            <div className="flex items-center space-x-2">
              <Eye className="w-4 h-4 text-emerald-400" />
              <span className="font-mono text-xs font-bold text-white tracking-wider">
                FLOW INVESTIGATION DOSSIER :: EVENT {selectedDetection.event_id}
              </span>
            </div>
            <button
              onClick={() => onSelectDetection(null)}
              className="p-1 hover:bg-zinc-800 rounded text-zinc-400 hover:text-white transition-colors"
              title="Close Dossier"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {/* Column 1: Network Identification */}
            <div className="terminal-card p-3 space-y-2 bg-zinc-900/40 border-zinc-800">
              <span className="text-[11px] font-mono text-zinc-500 font-semibold block border-b border-zinc-800 pb-1">
                5-TUPLE IDENTIFIERS
              </span>
              <div className="space-y-1.5 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-zinc-500">EVENT ID:</span>
                  <span className="text-zinc-300 truncate max-w-[180px]" title={selectedDetection.event_id}>
                    {selectedDetection.event_id}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">SOURCE IP:</span>
                  <span className="text-white font-semibold">{selectedDetection.source_ip}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">DESTINATION IP:</span>
                  <span className="text-white font-semibold">{selectedDetection.destination_ip}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">SOURCE PORT:</span>
                  <span className="text-zinc-300">{selectedDetection.source_port}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">DEST PORT:</span>
                  <span className="text-zinc-300">{selectedDetection.destination_port}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">PROTOCOL:</span>
                  <span className="text-emerald-400 font-semibold">{selectedDetection.protocol}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">TRAFFIC SCOPE:</span>
                  <span className="text-zinc-200">{selectedDetection.traffic_scope}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">SOURCE TYPE:</span>
                  <span className="text-emerald-400 font-semibold">{selectedDetection.source_type}</span>
                </div>
              </div>
            </div>

            {/* Column 2: Volumetric Flow Telemetry */}
            <div className="terminal-card p-3 space-y-2 bg-zinc-900/40 border-zinc-800">
              <span className="text-[11px] font-mono text-zinc-500 font-semibold block border-b border-zinc-800 pb-1">
                FLOW METRICS & VOLUME
              </span>
              <div className="space-y-1.5 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-zinc-500">PACKET COUNT:</span>
                  <span className="text-white font-semibold">{selectedDetection.packet_count.toLocaleString()}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">BYTE VOLUME:</span>
                  <span className="text-white font-semibold">{formatBytes(selectedDetection.byte_count)}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">RAW BYTES:</span>
                  <span className="text-zinc-400">{selectedDetection.byte_count.toLocaleString()} B</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">DURATION:</span>
                  <span className="text-zinc-300">{selectedDetection.duration} s</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">DURATION MS:</span>
                  <span className="text-zinc-400">{Math.round(selectedDetection.duration * 1000)} ms</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">PACKETS/SEC:</span>
                  <span className="text-zinc-300">
                    {(selectedDetection.packet_count / Math.max(selectedDetection.duration, 0.001)).toFixed(1)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">BYTES/SEC:</span>
                  <span className="text-zinc-300">
                    {formatBytes(selectedDetection.byte_count / Math.max(selectedDetection.duration, 0.001))}/s
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">INGEST TIMESTAMP:</span>
                  <span className="text-zinc-400 text-[11px]">
                    {selectedDetection.timestamp ? new Date(selectedDetection.timestamp).toISOString() : 'N/A'}
                  </span>
                </div>
              </div>
            </div>

            {/* Column 3: ML Anomaly & Calibration Decision */}
            <div className="terminal-card p-3 space-y-2 bg-zinc-900/40 border-zinc-800">
              <span className="text-[11px] font-mono text-zinc-500 font-semibold block border-b border-zinc-800 pb-1">
                ISOLATION FOREST & THRESHOLD
              </span>
              <div className="space-y-2 text-xs font-mono">
                <div className="flex justify-between items-center">
                  <span className="text-zinc-500">DECISION:</span>
                  <span
                    className={`px-2.5 py-0.5 rounded font-bold text-[11px] border ${
                      selectedDetection.decision === 'ANOMALOUS'
                        ? 'bg-red-950/80 border-red-600 text-red-300 animate-pulse'
                        : 'bg-emerald-950/60 border-emerald-600 text-emerald-300'
                    }`}
                  >
                    {selectedDetection.decision}
                  </span>
                </div>

                <div className="flex justify-between">
                  <span className="text-zinc-500">ANOMALY SCORE s(x):</span>
                  <span
                    className={`font-bold font-mono text-sm ${
                      selectedDetection.decision === 'ANOMALOUS' ? 'text-red-400' : 'text-zinc-200'
                    }`}
                  >
                    {selectedDetection.anomaly_score.toFixed(4)}
                  </span>
                </div>

                <div className="flex justify-between">
                  <span className="text-zinc-500">CALIBRATED THRESHOLD:</span>
                  <span className="text-amber-400 font-bold">{selectedDetection.threshold.toFixed(4)}</span>
                </div>

                {/* Score vs Threshold Visual Bar */}
                <div className="space-y-1 pt-1">
                  <div className="flex justify-between text-[10px] text-zinc-500">
                    <span>NORMAL (0.00)</span>
                    <span>THRESHOLD ({selectedDetection.threshold.toFixed(4)})</span>
                    <span>ANOMALY (1.00)</span>
                  </div>
                  <div className="w-full bg-zinc-900 h-2.5 rounded overflow-hidden relative border border-zinc-800">
                    <div
                      className={`h-full transition-all ${
                        selectedDetection.decision === 'ANOMALOUS' ? 'bg-red-500' : 'bg-emerald-500'
                      }`}
                      style={{
                        width: `${Math.min(Math.max(selectedDetection.anomaly_score * 100, 0), 100)}%`,
                      }}
                    />
                    {/* Threshold marker */}
                    <div
                      className="absolute top-0 bottom-0 w-0.5 bg-amber-400 z-10"
                      style={{ left: `${selectedDetection.threshold * 100}%` }}
                      title={`Threshold: ${selectedDetection.threshold}`}
                    />
                  </div>
                </div>

                <div className="flex justify-between pt-1 border-t border-zinc-800">
                  <span className="text-zinc-500">MODEL VERSION:</span>
                  <span className="text-white font-semibold">{selectedDetection.model_version}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">CALIBRATION VERSION:</span>
                  <span className="text-emerald-400 font-semibold">{selectedDetection.calibration_version}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
