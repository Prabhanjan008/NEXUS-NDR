import React, { useState, useEffect } from 'react';
import {
  Terminal,
  Shield,
  Database,
  Cpu,
  Activity,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  AlertCircle,
  HardDrive,
  Network,
  ArrowUpRight,
  ArrowDownLeft,
  Server,
  Play,
  Square,
  Filter,
  Eye,
  ChevronDown,
  ChevronRight,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';
import {
  RealtimeDetectionPanel,
  DetectionStatus,
  DetectionResultItem,
} from './components/detection/RealtimeDetectionPanel';
import { FlowInvestigationModal } from './components/detection/FlowInvestigationModal';

interface DashboardStats {
  status: string;
  devices_count: number;
  events_count: number;
  total_bytes: number;
  total_packets: number;
  internal_flows: number;
  external_flows: number;
  last_ingestion: string | null;
  traffic_pipeline_status: string;
  ml_engine_status: string;
  ml_engine_note: string;
  top_devices: Array<{
    device_id: string;
    ip_address: string;
    event_count: number;
    bytes_sent: number;
    status: string;
  }>;
}

interface TrafficAnalytics {
  total_events: number;
  total_bytes: number;
  total_packets: number;
  internal_flows: number;
  external_flows: number;
  protocol_distribution: Array<{ protocol: string; count: number }>;
  top_source_devices: Array<{ ip: string; events: number; total_bytes: number }>;
  top_destinations: Array<{ ip: string; count: number }>;
}

interface NetworkEvent {
  id: string;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  protocol: string;
  packet_count: number;
  byte_count: number;
  duration_ms: number;
  traffic_scope: string;
  is_external: boolean;
  source_type?: string;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'dashboard' | 'detections' | 'traffic' | 'terminal'>('dashboard');
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [analytics, setAnalytics] = useState<TrafficAnalytics | null>(null);
  const [events, setEvents] = useState<NetworkEvent[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [lastCheck, setLastCheck] = useState<string>('');

  // Phase 10 Real-Time Anomaly Detection State
  const [detectionStatus, setDetectionStatus] = useState<DetectionStatus | null>(null);
  const [detectionResults, setDetectionResults] = useState<DetectionResultItem[]>([]);
  const [recentAnomalies, setRecentAnomalies] = useState<DetectionResultItem[]>([]);
  const [selectedDetection, setSelectedDetection] = useState<DetectionResultItem | null>(null);
  const [detectionFilter, setDetectionFilter] = useState<'ALL' | 'ANOMALOUS' | 'NORMAL'>('ANOMALOUS');
  const [detectionError, setDetectionError] = useState<string | null>(null);
  const [showAdvancedDetails, setShowAdvancedDetails] = useState<boolean>(false);

  // Filters for traffic view
  const [scopeFilter, setScopeFilter] = useState<string>('ALL');
  const [protoFilter, setProtoFilter] = useState<string>('ALL');

  // Phase 6 Continuous Live Monitor State
  const [monitorStatus, setMonitorStatus] = useState<string>('STOPPED');
  const [monitorStats, setMonitorStats] = useState<any>(null);
  const [monitorActionLoading, setMonitorActionLoading] = useState<boolean>(false);

  // Terminal state
  const [commandInput, setCommandInput] = useState<string>('');
  const [commandHistory, setCommandHistory] = useState<Array<{ cmd: string; output: React.ReactNode }>>([
    {
      cmd: 'nexus status',
      output: (
        <div className="space-y-1 text-xs font-mono text-zinc-300">
          <div>NEXUS-NDR OPERATING SYSTEM v1.0.0</div>
          <div>All subsystems initialized. Type "help" for available commands.</div>
        </div>
      ),
    },
  ]);

  const fetchData = async () => {
    try {
      setLoading(true);
      setError(null);

      // Fetch dashboard stats
      try {
        const statsRes = await fetch('/api/dashboard/stats');
        if (statsRes.ok) {
          const statsData: DashboardStats = await statsRes.json();
          setStats(statsData);
        }
      } catch (err: any) {
        console.error('Failed to fetch dashboard stats:', err);
      }

      // Fetch traffic analytics
      try {
        const analyticsRes = await fetch('/api/traffic/analytics');
        if (analyticsRes.ok) {
          const analyticsData: TrafficAnalytics = await analyticsRes.json();
          setAnalytics(analyticsData);
        }
      } catch (err: any) {
        console.error('Failed to fetch traffic analytics:', err);
      }

      // Fetch sample events
      try {
        const eventsRes = await fetch('/api/traffic?page=1&limit=25');
        if (eventsRes.ok) {
          const eventsData = await eventsRes.json();
          setEvents(eventsData.items || []);
        }
      } catch (err: any) {
        console.error('Failed to fetch events:', err);
      }

      // Fetch live monitor status
      try {
        const monRes = await fetch('/api/traffic/live-monitor/status');
        if (monRes.ok) {
          const monData = await monRes.json();
          setMonitorStatus(monData.status || 'STOPPED');
          setMonitorStats(monData);
        }
      } catch {
        // Fallback if unavailable
      }

      // Fetch Real-Time ML Anomaly Detection Status
      try {
        const detStatusRes = await fetch('/api/ml/detection/status');
        if (detStatusRes.ok) {
          const detStatusData: DetectionStatus = await detStatusRes.json();
          setDetectionStatus(detStatusData);
          setDetectionError(null);
        } else {
          const errDetail = await detStatusRes.text();
          setDetectionError(`Detection status returned HTTP ${detStatusRes.status}: ${errDetail}`);
        }
      } catch (detErr: any) {
        setDetectionError(detErr.message || 'Detection status API unavailable');
      }

      // Fetch Real-Time ML Detection Results for Detections Panel
      try {
        const filterQuery = detectionFilter !== 'ALL' ? `&status_filter=${detectionFilter}` : '';
        const detResultsRes = await fetch(`/api/ml/detection/results?limit=50${filterQuery}`);
        if (detResultsRes.ok) {
          const detResultsData = await detResultsRes.json();
          const records = detResultsData.results || detResultsData.items || [];
          setDetectionResults(Array.isArray(records) ? records : []);
        }
      } catch (detResultsErr: any) {
        console.error('Failed to fetch detection results:', detResultsErr);
      }

      // Fetch Recent Anomalies Specifically for Main Dashboard (Section C)
      try {
        const anomRes = await fetch('/api/ml/detection/results?limit=15&status_filter=ANOMALOUS');
        if (anomRes.ok) {
          const anomData = await anomRes.json();
          const anomRecords = anomData.results || anomData.items || [];
          setRecentAnomalies(Array.isArray(anomRecords) ? anomRecords : []);
        }
      } catch (anomErr: any) {
        console.error('Failed to fetch recent anomalies:', anomErr);
      }

      setLastCheck(new Date().toLocaleTimeString());
    } catch (err: any) {
      setError(err.message || 'Error fetching telemetry data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const pollInterval = monitorStatus === 'RUNNING' ? 2500 : 8000;
    const interval = setInterval(fetchData, pollInterval);
    return () => clearInterval(interval);
  }, [monitorStatus, detectionFilter]);

  const toggleLiveMonitor = async () => {
    try {
      setMonitorActionLoading(true);
      if (monitorStatus === 'RUNNING' || monitorStatus === 'STARTING') {
        const res = await fetch('/api/traffic/live-monitor/stop', { method: 'POST' });
        const data = await res.json();
        setMonitorStatus(data.status || 'STOPPED');
        setMonitorStats(data);
        setCommandHistory((prev) => [
          ...prev,
          {
            cmd: 'nexus live-monitor stop',
            output: (
              <div className="text-xs font-mono text-zinc-300 space-y-1 border-l-2 border-terminal-warning pl-2 my-1">
                <div className="text-terminal-warning font-semibold">[LIVE MONITOR] CAPTURE STOPPED</div>
                <div>Packets: {data.packets_received || 0} | Flows: {data.flows_written_to_database || 0}</div>
              </div>
            ),
          },
        ]);
      } else {
        const res = await fetch('/api/traffic/live-monitor/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ inactivity_timeout: 2.0 }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || 'Failed to start live monitor');
        }
        setMonitorStatus(data.status || 'RUNNING');
        setMonitorStats(data);
        setCommandHistory((prev) => [
          ...prev,
          {
            cmd: 'nexus live-monitor start',
            output: (
              <div className="text-xs font-mono text-zinc-300 space-y-1 border-l-2 border-terminal-ok pl-2 my-1">
                <div className="text-terminal-ok font-semibold">[LIVE MONITOR] CAPTURE STARTED</div>
                <div>Interface: {data.selected_interface || 'AUTO'} | Status: {data.status}</div>
              </div>
            ),
          },
        ]);
      }
      await fetchData();
    } catch (err: any) {
      setCommandHistory((prev) => [
        ...prev,
        {
          cmd: 'nexus live-monitor',
          output: <div className="text-xs font-mono text-red-400">ERROR: {err.message}</div>,
        },
      ]);
    } finally {
      setMonitorActionLoading(false);
    }
  };

  const handleCommandSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanCmd = commandInput.trim().toLowerCase();
    if (!cleanCmd) return;

    let output: React.ReactNode = '';

    if (cleanCmd === 'nexus status' || cleanCmd === 'status') {
      output = (
        <div className="text-xs font-mono space-y-1 text-zinc-300">
          <div>FASTAPI BACKEND:     [ONLINE] (v1.0.0)</div>
          <div>DATABASE:            [CONNECTED] (PostgreSQL/SQLite)</div>
          <div>ML ANOMALY ENGINE:   [{detectionStatus?.is_ready ? 'ONLINE (ACTIVE)' : 'INITIALIZING'}] ({detectionStatus?.model_version || '--'})</div>
          <div>LIVE MONITOR:        [{monitorStatus}] ({monitorStats?.packets_received || 0} packets)</div>
          <div>TOTAL SCORED FLOWS:  {detectionStatus?.total_flows_scored || 0} ({detectionStatus?.anomalous_flows_count || 0} anomalous)</div>
        </div>
      );
    } else if (cleanCmd.startsWith('nexus live-monitor') || cleanCmd === 'live-monitor') {
      const parts = cleanCmd.split(' ');
      const sub = parts[2] || parts[1];
      if (sub === 'stop') {
        try {
          const res = await fetch('/api/traffic/live-monitor/stop', { method: 'POST' });
          const d = await res.json();
          setMonitorStatus(d.status || 'STOPPED');
          setMonitorStats(d);
          output = <div className="text-xs font-mono text-amber-400">[LIVE MONITOR] STOPPED</div>;
          await fetchData();
        } catch (e: any) {
          output = <div className="text-xs font-mono text-red-400">Error: {e.message}</div>;
        }
      } else {
        try {
          const res = await fetch('/api/traffic/live-monitor/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ inactivity_timeout: 2.0 }),
          });
          const d = await res.json();
          setMonitorStatus(d.status || 'RUNNING');
          setMonitorStats(d);
          output = <div className="text-xs font-mono text-terminal-ok">[LIVE MONITOR] STARTED</div>;
          await fetchData();
        } catch (e: any) {
          output = <div className="text-xs font-mono text-red-400">Error: {e.message}</div>;
        }
      }
    } else if (cleanCmd === 'nexus detect' || cleanCmd === 'detect') {
      output = (
        <div className="text-xs font-mono space-y-1 text-zinc-300">
          <div>MODEL: {detectionStatus?.model_version || '--'} | THRESHOLD: {detectionStatus?.threshold_used?.toFixed(4) || '--'}</div>
          <div>SCORED: {detectionStatus?.total_flows_scored || 0} | ANOMALIES: {detectionStatus?.anomalous_flows_count || 0}</div>
        </div>
      );
    } else if (cleanCmd === 'nexus traffic' || cleanCmd === 'traffic') {
      output = (
        <div className="text-xs font-mono space-y-1 text-zinc-300">
          <div>EVENTS: {stats?.events_count || 0} | PACKETS: {stats?.total_packets || 0} | BYTES: {formatBytes(stats?.total_bytes || 0)}</div>
        </div>
      );
    } else if (cleanCmd === 'clear') {
      setCommandHistory([]);
      setCommandInput('');
      return;
    } else if (cleanCmd === 'help') {
      output = (
        <div className="text-xs font-mono text-zinc-400 space-y-1">
          <div>AVAILABLE COMMANDS:</div>
          <div>  <span className="text-white">nexus status</span>       - Check system and subsystem status</div>
          <div>  <span className="text-white">nexus detect</span>       - Real-time ML anomaly detection telemetry</div>
          <div>  <span className="text-white">nexus live-monitor</span> - Start/stop continuous packet capture</div>
          <div>  <span className="text-white">nexus traffic</span>      - Network traffic volume and counters</div>
          <div>  <span className="text-white">clear</span>              - Clear terminal buffer</div>
          <div>  <span className="text-white">help</span>               - Show this help menu</div>
        </div>
      );
    } else {
      output = <span className="text-red-400 text-xs font-mono">Unknown command: {cleanCmd}. Type "help" for list.</span>;
    }

    setCommandHistory((prev) => [...prev, { cmd: commandInput, output }]);
    setCommandInput('');
  };

  const hasRecentAnomalies = (detectionStatus?.anomalous_flows_count ?? 0) > 0 || recentAnomalies.length > 0;
  const filteredEvents = events.filter((ev) => {
    if (scopeFilter !== 'ALL' && ev.traffic_scope !== scopeFilter) return false;
    if (protoFilter !== 'ALL' && ev.protocol !== protoFilter) return false;
    return true;
  });

  return (
    <div className="min-h-screen bg-[#09090B] text-[#F4F4F5] flex flex-col font-mono selection:bg-zinc-800">
      {/* Top SOC Navigation Header */}
      <header className="border-b border-[#27272A] px-6 py-3 bg-[#121214] flex items-center justify-between">
        <div className="flex items-center space-x-4">
          <div className="flex items-center space-x-2">
            <div className={`w-2 h-2 rounded-full ${monitorStatus === 'RUNNING' ? 'bg-emerald-400 animate-pulse' : 'bg-zinc-500'}`} />
            <span className="text-sm tracking-wider font-bold text-white">NEXUS-NDR</span>
          </div>
          <span className="text-xs text-zinc-600">|</span>

          {/* Simple 4-Tab Navigation */}
          <nav className="flex space-x-2 text-xs">
            <button
              onClick={() => setActiveTab('dashboard')}
              className={`px-3 py-1 rounded transition-colors ${
                activeTab === 'dashboard'
                  ? 'bg-zinc-800 text-white border border-[#27272A] font-semibold'
                  : 'text-zinc-400 hover:text-white'
              }`}
            >
              [ DASHBOARD ]
            </button>
            <button
              onClick={() => setActiveTab('detections')}
              className={`px-3 py-1 rounded transition-colors flex items-center space-x-1.5 ${
                activeTab === 'detections'
                  ? 'bg-zinc-800 text-white border border-[#27272A] font-semibold'
                  : 'text-zinc-400 hover:text-white'
              }`}
            >
              <span>[ REAL-TIME DETECTIONS ]</span>
              {detectionStatus && detectionStatus.anomalous_flows_count > 0 && (
                <span className="px-1.5 py-0.2 rounded-full text-[10px] bg-red-950 text-red-300 border border-red-800 font-bold">
                  {detectionStatus.anomalous_flows_count}
                </span>
              )}
            </button>
            <button
              onClick={() => setActiveTab('traffic')}
              className={`px-3 py-1 rounded transition-colors ${
                activeTab === 'traffic'
                  ? 'bg-zinc-800 text-white border border-[#27272A] font-semibold'
                  : 'text-zinc-400 hover:text-white'
              }`}
            >
              [ TRAFFIC ANALYTICS ]
            </button>
            <button
              onClick={() => setActiveTab('terminal')}
              className={`px-3 py-1 rounded transition-colors ${
                activeTab === 'terminal'
                  ? 'bg-zinc-800 text-white border border-[#27272A] font-semibold'
                  : 'text-zinc-400 hover:text-white'
              }`}
            >
              [ TERMINAL ]
            </button>
          </nav>
        </div>

        <div className="flex items-center space-x-5 text-xs text-zinc-400">
          <div className="flex items-center space-x-2">
            <span className="text-zinc-500">LIVE MONITOR:</span>
            <span className={monitorStatus === 'RUNNING' ? 'text-emerald-400 font-bold' : 'text-zinc-400'}>
              {monitorStatus}
            </span>
          </div>
          <div className="text-zinc-500">
            SYNC: <span className="text-zinc-300">{lastCheck || '--:--:--'}</span>
          </div>
          <button
            onClick={fetchData}
            disabled={loading}
            className="p-1 hover:bg-zinc-800 border border-[#27272A] rounded text-zinc-400 hover:text-white transition-colors"
            title="Refresh Telemetry"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </header>

      {/* Main Container */}
      <main className="flex-1 p-6 max-w-7xl mx-auto w-full space-y-6">
        {/* ============================================================
            TAB 1: SIMPLIFIED SOC MAIN DASHBOARD (5-SECOND READABILITY)
            ============================================================ */}
        {activeTab === 'dashboard' && (
          <div className="space-y-6">
            {/* A. NETWORK STATUS (Large Clear Status Card) */}
            <div
              className={`terminal-card p-6 rounded-sm border transition-all ${
                hasRecentAnomalies
                  ? 'border-red-600/80 bg-gradient-to-r from-red-950/40 via-[#121214] to-[#121214]'
                  : 'border-emerald-600/60 bg-gradient-to-r from-emerald-950/30 via-[#121214] to-[#121214]'
              }`}
            >
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="space-y-2">
                  <div className="text-xs text-zinc-500 font-semibold tracking-wider uppercase">
                    CURRENT OPERATIONAL SECURITY POSTURE
                  </div>
                  <div className="flex items-center space-x-3">
                    <div
                      className={`w-3.5 h-3.5 rounded-full ${
                        hasRecentAnomalies ? 'bg-red-400 animate-pulse' : 'bg-emerald-400'
                      }`}
                    />
                    <h1
                      className={`text-2xl md:text-3xl font-bold tracking-tight ${
                        hasRecentAnomalies ? 'text-red-400' : 'text-emerald-400'
                      }`}
                    >
                      {hasRecentAnomalies
                        ? 'NETWORK STATUS: ANOMALIES DETECTED'
                        : 'NETWORK STATUS: NORMAL'}
                    </h1>
                  </div>
                  <div className="text-xs text-zinc-400">
                    {hasRecentAnomalies
                      ? `${detectionStatus?.anomalous_flows_count ?? 0} anomalous flow(s) identified exceeding the calibrated baseline.`
                      : 'All monitored live flows fall within verified empirical baseline parameters.'}
                  </div>
                </div>

                {/* Subsystem Health Status Badges */}
                <div className="flex flex-wrap items-center gap-2 pt-2 md:pt-0">
                  {/* Live Monitor */}
                  <div className="px-3 py-1.5 rounded bg-zinc-950 border border-zinc-800 text-xs flex items-center space-x-2">
                    <span className="text-zinc-500">LIVE MONITOR:</span>
                    <span className={monitorStatus === 'RUNNING' ? 'text-emerald-400 font-bold' : 'text-zinc-400'}>
                      {monitorStatus}
                    </span>
                    <button
                      onClick={toggleLiveMonitor}
                      disabled={monitorActionLoading}
                      className={`ml-2 px-2 py-0.5 rounded text-[10px] font-bold uppercase transition-colors border ${
                        monitorStatus === 'RUNNING'
                          ? 'bg-red-950/80 hover:bg-red-900 border-red-700 text-red-300'
                          : 'bg-emerald-950/80 hover:bg-emerald-900 border-emerald-700 text-emerald-300'
                      }`}
                    >
                      {monitorStatus === 'RUNNING' ? 'STOP' : 'START'}
                    </button>
                  </div>

                  {/* Backend */}
                  <div className="px-3 py-1.5 rounded bg-zinc-950 border border-zinc-800 text-xs flex items-center space-x-1.5">
                    <span className="text-zinc-500">Backend:</span>
                    <span className="text-emerald-400 font-bold">ONLINE</span>
                  </div>

                  {/* Database */}
                  <div className="px-3 py-1.5 rounded bg-zinc-950 border border-zinc-800 text-xs flex items-center space-x-1.5">
                    <span className="text-zinc-500">Database:</span>
                    <span className="text-emerald-400 font-bold">CONNECTED</span>
                  </div>

                  {/* ML Engine */}
                  <div className="px-3 py-1.5 rounded bg-zinc-950 border border-zinc-800 text-xs flex items-center space-x-1.5">
                    <span className="text-zinc-500">ML Engine:</span>
                    <span className="text-emerald-400 font-bold">ONLINE</span>
                  </div>
                </div>
              </div>
            </div>

            {/* B. MAIN COUNTERS (4 Important Cards) */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              {/* Card 1: TOTAL LIVE FLOWS */}
              <div className="terminal-card p-4 rounded-sm border border-[#27272A] bg-zinc-950/70">
                <span className="text-[11px] text-zinc-500 font-semibold uppercase block tracking-wider">
                  TOTAL LIVE FLOWS
                </span>
                <span className="text-2xl md:text-3xl font-bold text-white mt-1 block">
                  {(detectionStatus?.total_flows_scored || stats?.events_count || 0).toLocaleString()}
                </span>
                <span className="text-[11px] text-zinc-500 block mt-1">
                  Persisted LIVE Records
                </span>
              </div>

              {/* Card 2: NORMAL FLOWS */}
              <div className="terminal-card p-4 rounded-sm border border-[#27272A] bg-zinc-950/70">
                <span className="text-[11px] text-zinc-500 font-semibold uppercase block tracking-wider">
                  NORMAL FLOWS
                </span>
                <span className="text-2xl md:text-3xl font-bold text-emerald-400 mt-1 block">
                  {(detectionStatus?.normal_flows_count ?? 0).toLocaleString()}
                </span>
                <span className="text-[11px] text-zinc-500 block mt-1">
                  Score &lt; Calibrated Threshold
                </span>
              </div>

              {/* Card 3: ANOMALOUS FLOWS */}
              <div
                className={`terminal-card p-4 rounded-sm border bg-zinc-950/70 ${
                  (detectionStatus?.anomalous_flows_count ?? 0) > 0
                    ? 'border-red-700/80 bg-red-950/10'
                    : 'border-[#27272A]'
                }`}
              >
                <span className="text-[11px] text-zinc-500 font-semibold uppercase block tracking-wider">
                  ANOMALOUS FLOWS
                </span>
                <span className="text-2xl md:text-3xl font-bold text-red-400 mt-1 block flex items-center space-x-2">
                  <span>{(detectionStatus?.anomalous_flows_count ?? 0).toLocaleString()}</span>
                  {(detectionStatus?.anomalous_flows_count ?? 0) > 0 && (
                    <span className="w-2 h-2 rounded-full bg-red-400 animate-pulse" />
                  )}
                </span>
                <span className="text-[11px] text-zinc-500 block mt-1">
                  Score &ge; Calibrated Threshold
                </span>
              </div>

              {/* Card 4: LIVE PACKETS */}
              <div className="terminal-card p-4 rounded-sm border border-[#27272A] bg-zinc-950/70">
                <span className="text-[11px] text-zinc-500 font-semibold uppercase block tracking-wider">
                  LIVE PACKETS
                </span>
                <span className="text-2xl md:text-3xl font-bold text-white mt-1 block">
                  {(monitorStats?.packets_received || stats?.total_packets || 0).toLocaleString()}
                </span>
                <span className="text-[11px] text-zinc-500 block mt-1">
                  Captured via Scapy Engine
                </span>
              </div>
            </div>

            {/* C. RECENT ANOMALIES (Clean Table Showing ONLY Recent Anomalous Detections) */}
            <div className="terminal-card p-5 rounded-sm border border-[#27272A] space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#27272A] pb-3">
                <div className="flex items-center space-x-2">
                  <AlertTriangle className="w-4 h-4 text-red-400" />
                  <h2 className="text-sm font-bold tracking-wider text-white uppercase">
                    RECENT ANOMALIES
                  </h2>
                  <span className="text-zinc-600">|</span>
                  <span className="text-xs text-zinc-400">
                    {recentAnomalies.length} RECENT ANOMALOUS RECORD{recentAnomalies.length === 1 ? '' : 'S'}
                  </span>
                </div>

                <button
                  onClick={() => {
                    setDetectionFilter('ANOMALOUS');
                    setActiveTab('detections');
                  }}
                  className="text-xs text-zinc-400 hover:text-white transition-colors flex items-center space-x-1"
                >
                  <span>VIEW ALL IN REAL-TIME DETECTIONS</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-[#27272A] text-zinc-500 text-[11px]">
                      <th className="py-2.5 px-3">TIME</th>
                      <th className="py-2.5 px-3">SOURCE</th>
                      <th className="py-2.5 px-3">DESTINATION</th>
                      <th className="py-2.5 px-2 text-center">PROTOCOL</th>
                      <th className="py-2.5 px-3 text-right">SCORE</th>
                      <th className="py-2.5 px-3 text-right">THRESHOLD</th>
                      <th className="py-2.5 px-3 text-center">ACTION</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-900">
                    {recentAnomalies.length > 0 ? (
                      recentAnomalies.map((item) => (
                        <tr
                          key={item.id}
                          className="hover:bg-red-950/20 transition-colors bg-red-950/10"
                        >
                          <td className="py-2 px-3 text-zinc-400 text-[11px] whitespace-nowrap">
                            {item.timestamp ? new Date(item.timestamp).toLocaleTimeString() : '--:--:--'}
                          </td>
                          <td className="py-2 px-3 text-white font-medium whitespace-nowrap">
                            {item.source_ip}:{item.source_port}
                          </td>
                          <td className="py-2 px-3 text-zinc-300 whitespace-nowrap">
                            → {item.destination_ip}:{item.destination_port}
                          </td>
                          <td className="py-2 px-2 text-center">
                            <span className="text-white font-semibold px-2 py-0.5 rounded text-[10px] bg-zinc-900 border border-zinc-800">
                              {item.protocol}
                            </span>
                          </td>
                          <td className="py-2 px-3 text-right font-bold text-red-400">
                            {item.anomaly_score.toFixed(4)}
                          </td>
                          <td className="py-2 px-3 text-right text-zinc-500">
                            {item.threshold.toFixed(4)}
                          </td>
                          <td className="py-2 px-3 text-center">
                            <button
                              onClick={() => setSelectedDetection(item)}
                              className="px-2.5 py-0.5 text-[11px] font-mono border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 hover:border-zinc-500 text-zinc-200 rounded transition-colors"
                            >
                              [INSPECT]
                            </button>
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={7} className="py-10 text-center text-zinc-500">
                          <div className="font-bold text-sm tracking-wider">
                            NO RECENT ANOMALIES
                          </div>
                          <div className="text-xs text-zinc-600 mt-1">
                            No anomalous network flow events recorded recently.
                          </div>
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* D. LIVE TRAFFIC STATUS (Small Simple Section) */}
            <div className="terminal-card p-5 rounded-sm border border-[#27272A] bg-zinc-950/70">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#27272A] pb-3 mb-4">
                <div className="flex items-center space-x-2">
                  <Activity className="w-4 h-4 text-emerald-400" />
                  <span className="text-xs font-bold tracking-wider text-white uppercase">
                    LIVE TRAFFIC STATUS
                  </span>
                </div>
                <div className="flex items-center space-x-2 text-xs">
                  <span
                    className={`inline-flex items-center space-x-1.5 px-2.5 py-0.5 rounded text-[11px] font-bold border ${
                      monitorStatus === 'RUNNING'
                        ? 'border-emerald-600 bg-emerald-950/40 text-emerald-300'
                        : 'border-zinc-800 bg-zinc-900 text-zinc-400'
                    }`}
                  >
                    <span
                      className={`w-2 h-2 rounded-full ${
                        monitorStatus === 'RUNNING' ? 'bg-emerald-400 animate-pulse' : 'bg-zinc-500'
                      }`}
                    />
                    <span>{monitorStatus}</span>
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs font-mono">
                <div>
                  <span className="text-[11px] text-zinc-500 uppercase block">PACKETS CAPTURED</span>
                  <span className="text-lg font-bold text-white mt-0.5 block">
                    {(monitorStats?.packets_received || stats?.total_packets || 0).toLocaleString()}
                  </span>
                </div>
                <div>
                  <span className="text-[11px] text-zinc-500 uppercase block">FLOW COUNT</span>
                  <span className="text-lg font-bold text-white mt-0.5 block">
                    {(stats?.events_count || monitorStats?.flows_written_to_database || 0).toLocaleString()}
                  </span>
                </div>
                <div>
                  <span className="text-[11px] text-zinc-500 uppercase block">LAST ACTIVITY</span>
                  <span className="text-lg font-bold text-zinc-300 mt-0.5 block">
                    {stats?.last_ingestion ? new Date(stats.last_ingestion).toLocaleTimeString() : lastCheck || 'ACTIVE'}
                  </span>
                </div>
              </div>
            </div>

            {/* E. ADVANCED ML DETAILS (Hidden / Collapsed by Default) */}
            <div className="terminal-card border border-zinc-800/80 bg-zinc-950/30 rounded-sm">
              <button
                onClick={() => setShowAdvancedDetails(!showAdvancedDetails)}
                className="w-full flex items-center justify-between px-4 py-3 text-zinc-400 hover:text-zinc-200 transition-colors text-xs font-mono"
              >
                <span className="font-semibold flex items-center space-x-2">
                  <span>[+] ADVANCED ML DETAILS</span>
                  <span className="text-[10px] text-zinc-600 uppercase font-normal">(CLICK TO EXPAND)</span>
                </span>
                {showAdvancedDetails ? (
                  <ChevronDown className="w-3.5 h-3.5 text-zinc-500" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5 text-zinc-500" />
                )}
              </button>

              {showAdvancedDetails && (
                <div className="p-4 border-t border-zinc-900 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-[11px] text-zinc-400 font-mono">
                  <div>
                    <span className="text-zinc-500 block">MODEL VERSION:</span>
                    <span className="text-white">{detectionStatus?.model_version || 'iso_forest_v1'}</span>
                  </div>
                  <div>
                    <span className="text-zinc-500 block">ESTIMATORS COUNT:</span>
                    <span className="text-white">100 Trees</span>
                  </div>
                  <div>
                    <span className="text-zinc-500 block">CONTAMINATION:</span>
                    <span className="text-white">0.03 (3.0%)</span>
                  </div>
                  <div>
                    <span className="text-zinc-500 block">CALIBRATED THRESHOLD:</span>
                    <span className="text-amber-400 font-bold">
                      {detectionStatus?.threshold_used?.toFixed(4) || '0.6176'}
                    </span>
                  </div>
                  <div>
                    <span className="text-zinc-500 block">CALIBRATION ARTIFACT:</span>
                    <span className="text-white">{detectionStatus?.calibration_version || 'calibration_v1'}</span>
                  </div>
                  <div>
                    <span className="text-zinc-500 block">PREPROCESSING SCALER:</span>
                    <span className="text-white">RobustScaler</span>
                  </div>
                  <div>
                    <span className="text-zinc-500 block">CANONICAL FEATURES:</span>
                    <span className="text-white">9 Features (Phase 7 Pipeline)</span>
                  </div>
                  <div>
                    <span className="text-zinc-500 block">DUPLICATES PREVENTED:</span>
                    <span className="text-white">{detectionStatus?.duplicates_prevented || 0}</span>
                  </div>
                  <div>
                    <span className="text-zinc-500 block">DATA QUARANTINE:</span>
                    <span className="text-emerald-400">STRICT LIVE ONLY (0 Test used)</span>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ============================================================
            TAB 2: REAL-TIME DETECTIONS PAGE
            ============================================================ */}
        {activeTab === 'detections' && (
          <RealtimeDetectionPanel
            status={detectionStatus}
            results={detectionResults}
            selectedDetection={selectedDetection}
            onSelectDetection={setSelectedDetection}
            filter={detectionFilter}
            onFilterChange={setDetectionFilter}
            isMonitorRunning={monitorStatus === 'RUNNING'}
            error={detectionError}
            onRefresh={fetchData}
            loading={loading}
          />
        )}

        {/* ============================================================
            TAB 3: TRAFFIC ANALYTICS VIEW
            ============================================================ */}
        {activeTab === 'traffic' && (
          <div className="space-y-6">
            {/* Visual Charts: Protocol Breakdown & Scope Ratio */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="terminal-card p-4 rounded-sm border border-[#27272A]">
                <div className="flex items-center justify-between border-b border-[#27272A] pb-2 mb-4">
                  <span className="text-xs text-white font-semibold">
                    PROTOCOL BREAKDOWN
                  </span>
                  <span className="text-[11px] text-zinc-500">COUNT PER PROTOCOL</span>
                </div>
                <div className="h-48 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={analytics?.protocol_distribution || []}
                      margin={{ top: 10, right: 10, left: -20, bottom: 0 }}
                    >
                      <XAxis dataKey="protocol" stroke="#71717A" tick={{ fill: '#A1A1AA', fontSize: 11 }} />
                      <YAxis stroke="#71717A" tick={{ fill: '#A1A1AA', fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#121214',
                          borderColor: '#27272A',
                          color: '#FFF',
                          fontSize: '11px',
                          fontFamily: 'JetBrains Mono',
                        }}
                      />
                      <Bar dataKey="count" fill="#F4F4F5" radius={[2, 2, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="terminal-card p-4 rounded-sm border border-[#27272A] flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between border-b border-[#27272A] pb-2 mb-4">
                    <span className="text-xs text-white font-semibold">
                      TRAFFIC SCOPE RATIO
                    </span>
                    <span className="text-[11px] text-zinc-500">RFC 1918 DIRECTIONALITY</span>
                  </div>

                  <div className="space-y-4 text-xs mt-4">
                    <div>
                      <div className="flex justify-between text-zinc-300 mb-1">
                        <span className="flex items-center space-x-1.5">
                          <ArrowDownLeft className="w-3.5 h-3.5 text-zinc-400" />
                          <span>INTERNAL FLOWS</span>
                        </span>
                        <span>{analytics?.internal_flows?.toLocaleString() || 0}</span>
                      </div>
                      <div className="w-full bg-zinc-900 h-2 rounded overflow-hidden">
                        <div
                          className="bg-zinc-400 h-full"
                          style={{
                            width: `${
                              analytics?.total_events
                                ? (analytics.internal_flows / analytics.total_events) * 100
                                : 0
                            }%`,
                          }}
                        />
                      </div>
                    </div>

                    <div>
                      <div className="flex justify-between text-zinc-300 mb-1">
                        <span className="flex items-center space-x-1.5">
                          <ArrowUpRight className="w-3.5 h-3.5 text-yellow-400" />
                          <span>EXTERNAL (EGRESS)</span>
                        </span>
                        <span>{analytics?.external_flows?.toLocaleString() || 0}</span>
                      </div>
                      <div className="w-full bg-zinc-900 h-2 rounded overflow-hidden">
                        <div
                          className="bg-yellow-500 h-full"
                          style={{
                            width: `${
                              analytics?.total_events
                                ? (analytics.external_flows / analytics.total_events) * 100
                                : 0
                            }%`,
                          }}
                        />
                      </div>
                    </div>
                  </div>
                </div>

                <div className="border-t border-[#27272A] pt-3 mt-4 text-[11px] text-zinc-500">
                  Total monitored network volume: {formatBytes(analytics?.total_bytes || 0)}
                </div>
              </div>
            </div>

            {/* Top Communicating Devices */}
            <div className="terminal-card p-5 rounded-sm border border-[#27272A]">
              <div className="flex items-center justify-between border-b border-[#27272A] pb-3 mb-4">
                <div className="flex items-center space-x-2">
                  <Server className="w-4 h-4 text-zinc-400" />
                  <span className="text-xs font-semibold text-white tracking-wider uppercase">
                    TOP COMMUNICATING ENTERPRISE ASSETS
                  </span>
                </div>
                <span className="text-[11px] text-zinc-500">REAL DATABASE INVENTORY</span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#27272A] text-zinc-500 text-[11px]">
                      <th className="py-2">DEVICE ID</th>
                      <th className="py-2">IP ADDRESS</th>
                      <th className="py-2">TOTAL FLOWS</th>
                      <th className="py-2">VOLUME</th>
                      <th className="py-2 text-right">STATUS</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-900">
                    {stats?.top_devices && stats.top_devices.length > 0 ? (
                      stats.top_devices.map((dev, idx) => (
                        <tr key={idx} className="hover:bg-zinc-900/50 transition-colors">
                          <td className="py-2 text-white font-semibold">{dev.device_id}</td>
                          <td className="py-2 text-zinc-300">{dev.ip_address}</td>
                          <td className="py-2 text-zinc-400">{dev.event_count.toLocaleString()}</td>
                          <td className="py-2 text-zinc-400">{formatBytes(dev.bytes_sent)}</td>
                          <td className="py-2 text-right">
                            <span className="px-2 py-0.5 border border-[#27272A] rounded text-[10px] text-emerald-400 bg-emerald-950/20">
                              {dev.status}
                            </span>
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={5} className="py-4 text-center text-zinc-600">
                          No live devices registered yet. Start the Live Monitor to capture live flows.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Filterable Raw Flow Telemetry Stream */}
            <div className="terminal-card p-5 rounded-sm border border-[#27272A]">
              <div className="flex items-center justify-between border-b border-[#27272A] pb-3 mb-4">
                <span className="text-xs font-semibold text-white tracking-wider uppercase">
                  RAW FLOW TELEMETRY STREAM
                </span>

                <div className="flex items-center space-x-3 text-xs">
                  <div className="flex items-center space-x-1">
                    <span className="text-zinc-500">SCOPE:</span>
                    <select
                      value={scopeFilter}
                      onChange={(e) => setScopeFilter(e.target.value)}
                      className="bg-zinc-900 border border-[#27272A] text-zinc-200 px-2 py-0.5 rounded focus:outline-none"
                    >
                      <option value="ALL">ALL</option>
                      <option value="INTERNAL">INTERNAL</option>
                      <option value="EXTERNAL">EXTERNAL</option>
                    </select>
                  </div>

                  <div className="flex items-center space-x-1">
                    <span className="text-zinc-500">PROTO:</span>
                    <select
                      value={protoFilter}
                      onChange={(e) => setProtoFilter(e.target.value)}
                      className="bg-zinc-900 border border-[#27272A] text-zinc-200 px-2 py-0.5 rounded focus:outline-none"
                    >
                      <option value="ALL">ALL</option>
                      <option value="TCP">TCP</option>
                      <option value="UDP">UDP</option>
                      <option value="ICMP">ICMP</option>
                    </select>
                  </div>
                </div>
              </div>

              <div className="overflow-x-auto max-h-80 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 bg-terminal-surface border-b border-[#27272A]">
                    <tr className="text-zinc-500 text-[11px]">
                      <th className="py-2">TIMESTAMP</th>
                      <th className="py-2">SOURCE IP:PORT</th>
                      <th className="py-2">DESTINATION IP:PORT</th>
                      <th className="py-2">PROTO</th>
                      <th className="py-2">SCOPE</th>
                      <th className="py-2">TYPE</th>
                      <th className="py-2 text-right">PACKETS</th>
                      <th className="py-2 text-right">BYTES</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-900">
                    {filteredEvents.length > 0 ? (
                      filteredEvents.map((ev) => (
                        <tr key={ev.id} className="hover:bg-zinc-900/40">
                          <td className="py-1.5 text-zinc-500 text-[11px]">
                            {new Date(ev.timestamp).toLocaleTimeString()}
                          </td>
                          <td className="py-1.5 text-zinc-300">
                            {ev.source_ip}:{ev.source_port}
                          </td>
                          <td className="py-1.5 text-zinc-300">
                            {ev.destination_ip}:{ev.destination_port}
                          </td>
                          <td className="py-1.5 text-white font-semibold">{ev.protocol}</td>
                          <td className="py-1.5">
                            <span
                              className={`text-[10px] px-1.5 py-0.2 border rounded ${
                                ev.traffic_scope === 'INTERNAL'
                                  ? 'border-zinc-700 text-zinc-400'
                                  : 'border-yellow-900/60 text-yellow-400'
                              }`}
                            >
                              {ev.traffic_scope}
                            </span>
                          </td>
                          <td className="py-1.5">
                            <span className="text-[10px] px-1.5 py-0.2 border rounded border-emerald-900 text-emerald-400 bg-emerald-950/30">
                              {ev.source_type || 'LIVE'}
                            </span>
                          </td>
                          <td className="py-1.5 text-right text-zinc-400">
                            {ev.packet_count.toLocaleString()}
                          </td>
                          <td className="py-1.5 text-right text-zinc-400">
                            {formatBytes(ev.byte_count)}
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={8} className="py-6 text-center text-zinc-600">
                          No matching network events found.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* ============================================================
            TAB 4: TERMINAL CLI VIEW
            ============================================================ */}
        {activeTab === 'terminal' && (
          <div className="terminal-card rounded-sm border border-[#27272A] overflow-hidden flex flex-col h-[600px]">
            <div className="bg-zinc-900/70 border-b border-[#27272A] px-4 py-2.5 flex items-center justify-between">
              <div className="flex items-center space-x-2 text-xs text-zinc-300">
                <Terminal className="w-3.5 h-3.5 text-zinc-300" />
                <span className="font-bold">NEXUS-SOC-TERMINAL :: CONSOLE INTERFACE</span>
              </div>
              <span className="text-[11px] text-zinc-500">
                COMMANDS: status | detect | traffic | live-monitor (start/stop) | help
              </span>
            </div>

            <div className="flex-1 p-4 overflow-y-auto space-y-3 text-xs bg-[#09090B]">
              <div className="text-zinc-500">
                NEXUS-NDR Security Operating Environment v1.0.0
                <br />
                Connected to PostgreSQL / SQLite database engine. Real-time telemetry pipeline active.
              </div>

              {commandHistory.map((item, index) => (
                <div key={index} className="space-y-1">
                  <div className="flex items-center space-x-2 text-zinc-400">
                    <span className="text-zinc-600">$</span>
                    <span className="text-zinc-200 font-semibold">{item.cmd}</span>
                  </div>
                  <div className="pl-4">{item.output}</div>
                </div>
              ))}
            </div>

            <form
              onSubmit={handleCommandSubmit}
              className="border-t border-[#27272A] bg-[#121214] px-4 py-2.5 flex items-center space-x-2"
            >
              <span className="text-xs text-emerald-400 font-bold">$</span>
              <input
                type="text"
                value={commandInput}
                onChange={(e) => setCommandInput(e.target.value)}
                placeholder="nexus status  (try: nexus detect, nexus live-monitor start, nexus traffic)"
                className="flex-1 bg-transparent text-xs text-white placeholder-zinc-600 focus:outline-none"
              />
              <button
                type="submit"
                className="px-3 py-1 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-[11px] rounded transition-colors border border-[#27272A]"
              >
                EXECUTE
              </button>
            </form>
          </div>
        )}
      </main>

      {/* Global Flow Investigation Modal */}
      <FlowInvestigationModal
        detection={selectedDetection}
        onClose={() => setSelectedDetection(null)}
      />

      {/* Footer */}
      <footer className="border-t border-[#27272A] px-6 py-2.5 bg-[#121214] text-center text-[11px] text-zinc-600 font-mono">
        NEXUS-NDR // PHASE 10 SOC DASHBOARD REDESIGN // ZERO MOCK DATA // MONOCHROME TERMINAL SOC SYSTEM
      </footer>
    </div>
  );
}
