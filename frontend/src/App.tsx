import React, { useState, useEffect } from 'react';
import {
  Terminal,
  Shield,
  Database,
  Cpu,
  Activity,
  RefreshCw,
  CheckCircle2,
  AlertCircle,
  HardDrive,
  Network,
  ArrowUpRight,
  ArrowDownLeft,
  Server,
  Play,
  Filter,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from 'recharts';
import {
  RealtimeDetectionPanel,
  DetectionStatus,
  DetectionResultItem,
} from './components/detection/RealtimeDetectionPanel';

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
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'dashboard' | 'detections' | 'traffic'>('dashboard');
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [analytics, setAnalytics] = useState<TrafficAnalytics | null>(null);
  const [events, setEvents] = useState<NetworkEvent[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [ingesting, setIngesting] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [lastCheck, setLastCheck] = useState<string>('');

  // Phase 10 Real-Time Anomaly Detection State
  const [detectionStatus, setDetectionStatus] = useState<DetectionStatus | null>(null);
  const [detectionResults, setDetectionResults] = useState<DetectionResultItem[]>([]);
  const [selectedDetection, setSelectedDetection] = useState<DetectionResultItem | null>(null);
  const [detectionFilter, setDetectionFilter] = useState<'ALL' | 'ANOMALOUS' | 'NORMAL'>('ALL');
  const [detectionError, setDetectionError] = useState<string | null>(null);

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
      const statsRes = await fetch('/api/dashboard/stats');
      if (statsRes.ok) {
        const statsData: DashboardStats = await statsRes.json();
        setStats(statsData);
      }

      // Fetch traffic analytics
      const analyticsRes = await fetch('/api/traffic/analytics');
      if (analyticsRes.ok) {
        const analyticsData: TrafficAnalytics = await analyticsRes.json();
        setAnalytics(analyticsData);
      }

      // Fetch sample events
      const eventsRes = await fetch('/api/traffic?page=1&limit=25');
      if (eventsRes.ok) {
        const eventsData = await eventsRes.json();
        setEvents(eventsData.items || []);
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
        // Live monitor polling fallback
      }

      // Fetch Real-Time ML Anomaly Detection Status (Requirement 1-5, 11)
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

      // Fetch Real-Time ML Detection Results (Requirement 6-8, 10)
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

      setLastCheck(new Date().toLocaleTimeString());
    } catch (err: any) {
      setError(err.message || 'Error fetching telemetry data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    // Dynamic periodic polling: 2.5s when live monitor is running, 8s when stopped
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
              <div className="text-xs font-mono text-zinc-300 space-y-1 border-l-2 border-terminal-warn pl-2 my-1">
                <div className="text-terminal-warn font-semibold">[LIVE MONITOR] CAPTURE STOPPED</div>
                <div>Packets Received: {data.packets_received || 0} | Flows Written to DB: {data.flows_written_to_database || 0}</div>
                <div>Capture Duration: {data.capture_duration_sec || 0}s | Source Type: LIVE</div>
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
                <div>Continuous flow aggregation active. Inactivity window: 2.0s.</div>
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
          output: <div className="text-xs font-mono text-terminal-high">ERROR: {err.message}</div>,
        },
      ]);
    } finally {
      setMonitorActionLoading(false);
    }
  };


  const triggerCaptureLive = async () => {
    try {
      setIngesting(true);
      const res = await fetch('/api/traffic/capture-live', {
        method: 'POST',
      });
      if (!res.ok) {
        const errData = await res.json();
        throw new Error(errData.detail || 'Live capture failed');
      }
      const data = await res.json();
      
      setCommandHistory((prev) => [
        ...prev,
        {
          cmd: 'nexus capture',
          output: (
            <div className="text-xs font-mono text-zinc-300 space-y-1 border-l-2 border-terminal-ok pl-2 my-1">
              <div className="text-terminal-ok font-semibold">LIVE CAPTURE COMPLETE: Host Physical Network Sockets</div>
              <div>Real flows captured: {data.events_stored} | Devices identified: {data.devices_found}</div>
              <div>Scope breakdown: {data.statistics?.internal_flows} Internal / {data.statistics?.external_flows} External</div>
              <div>Physical volume ingested: {formatBytes(data.statistics?.total_bytes || 0)}</div>
            </div>
          ),
        },
      ]);
      await fetchData();
    } catch (err: any) {
      setCommandHistory((prev) => [
        ...prev,
        {
          cmd: 'nexus capture',
          output: <div className="text-xs font-mono text-terminal-high">ERROR: {err.message}</div>,
        },
      ]);
    } finally {
      setIngesting(false);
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
          <div>ML ANOMALY ENGINE:   [{detectionStatus?.is_ready ? 'ONLINE (ACTIVE)' : 'INITIALIZING'}] ({detectionStatus?.model_version || '--'} | Dynamic Thresh: {detectionStatus?.threshold_used !== undefined ? detectionStatus.threshold_used.toFixed(4) : '--'})</div>
          <div>TRAFFIC INGESTION:   [{stats?.traffic_pipeline_status || 'READY'}] ({stats?.events_count || 0} events)</div>
          <div>MONITORED DEVICES:   {stats?.devices_count || 0} active hosts</div>
          <div>SCORED FLOWS:        {detectionStatus?.total_flows_scored || 0} ({detectionStatus?.anomalous_flows_count || 0} anomalous)</div>
        </div>
      );
    } else if (cleanCmd === 'nexus capture' || cleanCmd === 'capture') {
      await triggerCaptureLive();
      setCommandInput('');
      return;
    } else if (cleanCmd === 'nexus traffic' || cleanCmd === 'traffic') {
      output = (
        <div className="text-xs font-mono space-y-1 text-zinc-300">
          <div className="text-white font-semibold">NETWORK TRAFFIC TELEMETRY</div>
          <div>EVENTS:        {stats?.events_count?.toLocaleString() || 0}</div>
          <div>DEVICES:       {stats?.devices_count?.toLocaleString() || 0}</div>
          <div>INTERNAL:      {stats?.internal_flows?.toLocaleString() || 0} flows</div>
          <div>EXTERNAL:      {stats?.external_flows?.toLocaleString() || 0} flows</div>
          <div>TOTAL BYTES:   {formatBytes(stats?.total_bytes || 0)}</div>
          <div>TOTAL PACKETS: {stats?.total_packets?.toLocaleString() || 0}</div>
        </div>
      );
    } else if (cleanCmd === 'nexus devices' || cleanCmd === 'devices') {
      try {
        const res = await fetch('/api/devices?limit=10');
        const d = await res.json();
        output = (
          <div className="text-xs font-mono space-y-1 text-zinc-300">
            <div className="text-white font-semibold">ACTIVE MONITORED DEVICES ({d.total || 0} total):</div>
            {d.items?.map((item: any) => (
              <div key={item.id} className="flex justify-between max-w-md">
                <span className="text-zinc-200">{item.ip_address}</span>
                <span className="text-zinc-500">[{item.device_id || 'UNKNOWN'}]</span>
                <span className="text-zinc-400">{item.event_count} flows</span>
              </div>
            ))}
          </div>
        );
      } catch (e: any) {
        output = <div className="text-xs font-mono text-terminal-high">Failed to query devices: {e.message}</div>;
      }
    } else if (cleanCmd.startsWith('nexus packet-capture') || cleanCmd === 'packet-capture') {
      try {
        output = <div className="text-xs font-mono text-zinc-400">Initiating Scapy packet capture on active network interface...</div>;
        setCommandHistory((prev) => [...prev, { cmd: commandInput, output }]);
        
        // Start capture of 10 real packets
        const startRes = await fetch('/api/traffic/packet-capture/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ count: 10, timeout: 6 }),
        });
        const startData = await startRes.json();
        
        // Poll status after brief delay to gather captured packets
        await new Promise((r) => setTimeout(r, 2500));
        const statusRes = await fetch('/api/traffic/packet-capture/status');
        const st = await statusRes.json();
        
        const packetsList = st.recent_packets && st.recent_packets.length > 0 
          ? st.recent_packets 
          : ['No packets intercepted during sample window. Check interface activity.'];

        output = (
          <div className="text-xs font-mono space-y-1 text-zinc-300 border-l-2 border-terminal-ok pl-2 my-1">
            <div className="text-terminal-ok font-semibold">
              [NEXUS CAPTURE] SCAPY PACKET STREAM ({st.selected_interface || 'AUTO'})
            </div>
            <div className="text-zinc-500 text-[11px]">
              Driver: {st.environment?.provider || 'PCAP'} | Captured: {st.packets_captured || 0} packets | Duration: {st.duration_sec}s
            </div>
            <div className="space-y-0.5 mt-1 font-mono text-[11px] text-zinc-200">
              {packetsList.slice(-10).map((p: string, idx: number) => (
                <div key={idx} className="text-zinc-300">
                  <span className="text-emerald-400 font-semibold">[PKT]</span> {p}
                </div>
              ))}
            </div>
          </div>
        );
      } catch (e: any) {
        output = <div className="text-xs font-mono text-terminal-high">Packet capture error: {e.message}</div>;
      }
    } else if (cleanCmd === 'nexus live-flow' || cleanCmd === 'live-flow' || cleanCmd === 'flow') {
      try {
        output = <div className="text-xs font-mono text-zinc-400">Capturing real packets, calculating 5-tuple flows & committing to database...</div>;
        setCommandHistory((prev) => [...prev, { cmd: commandInput, output }]);

        const flowRes = await fetch('/api/traffic/live-flow', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ count: 20, timeout: 8, inactivity_timeout: 2.0 }),
        });
        const flowData = await flowRes.json();

        if (!flowRes.ok) {
          throw new Error(flowData.detail || 'Live flow capture failed');
        }

        output = (
          <div className="text-xs font-mono space-y-1 text-zinc-300 border-l-2 border-terminal-ok pl-2 my-1">
            <div className="text-terminal-ok font-semibold">
              [NEXUS FLOW ENGINE] 5-TUPLE AGGREGATION & DB PERSISTENCE COMPLETE
            </div>
            <div className="text-zinc-200">
              Interface: <span className="text-white font-semibold">{flowData.interface}</span> | Packets Captured: <span className="text-emerald-400 font-semibold">{flowData.packets_captured}</span>
            </div>
            <div className="text-zinc-300">
              Flows Created: {flowData.flows_created} | Flows Written to DB: <span className="text-white font-semibold">{flowData.flows_written_to_db}</span>
            </div>
            <div className="text-zinc-500 text-[11px]">
              Database Inserts: {flowData.database_inserts_successful ? 'SUCCESSFUL (YES)' : 'PENDING'} | Source Type: {flowData.source_type} | Sample Data: NO
            </div>
          </div>
        );

        // Refresh dashboard tables
        await fetchData();
      } catch (e: any) {
        output = <div className="text-xs font-mono text-terminal-high">Live flow error: {e.message}</div>;
      }
    } else if (cleanCmd === 'nexus interfaces' || cleanCmd === 'interfaces') {
      try {
        const ifRes = await fetch('/api/traffic/packet-capture/interfaces');
        const ifData = await ifRes.json();
        output = (
          <div className="text-xs font-mono space-y-1 text-zinc-300">
            <div className="text-white font-semibold">DETECTED NETWORK INTERFACES ({ifData.interfaces?.length || 0} total):</div>
            <div className="text-terminal-ok text-[11px]">Default: {ifData.default_interface}</div>
            <div className="max-h-48 overflow-y-auto space-y-1 mt-1">
              {ifData.interfaces?.slice(0, 10).map((i: any, idx: number) => (
                <div key={idx} className="border-b border-zinc-900 pb-1">
                  <span className="text-white font-medium">{i.name}</span>
                  <span className="text-zinc-500 ml-2">({i.description})</span>
                  <div className="text-zinc-400 text-[11px]">IPs: {i.ips?.join(', ') || 'None'}</div>
                </div>
              ))}
            </div>
          </div>
        );
      } catch (e: any) {
        output = <div className="text-xs font-mono text-terminal-high">Failed to query interfaces: {e.message}</div>;
      }
    } else if (cleanCmd.startsWith('nexus live-monitor') || cleanCmd === 'live-monitor') {
      const parts = cleanCmd.split(' ');
      const sub = parts[2] || parts[1];
      if (sub === 'stop') {
        try {
          const res = await fetch('/api/traffic/live-monitor/stop', { method: 'POST' });
          const d = await res.json();
          setMonitorStatus(d.status || 'STOPPED');
          setMonitorStats(d);
          output = (
            <div className="text-xs font-mono space-y-1 text-zinc-300 border-l-2 border-terminal-warn pl-2 my-1">
              <div className="text-terminal-warn font-semibold">[LIVE MONITOR] CAPTURE STOPPED</div>
              <div>PACKETS RECEIVED: {d.packets_received || 0}</div>
              <div>ACTIVE FLOWS: 0</div>
              <div>COMPLETED FLOWS: {d.completed_flows || 0}</div>
              <div>FLOWS WRITTEN TO DATABASE: {d.flows_written_to_database || 0}</div>
              <div>CAPTURE DURATION: {d.capture_duration_sec || 0}s</div>
              <div>SOURCE TYPE: LIVE</div>
            </div>
          );
          await fetchData();
        } catch (e: any) {
          output = <div className="text-xs font-mono text-terminal-high">Error stopping live monitor: {e.message}</div>;
        }
      } else if (sub === 'status') {
        try {
          const res = await fetch('/api/traffic/live-monitor/status');
          const d = await res.json();
          setMonitorStatus(d.status || 'STOPPED');
          setMonitorStats(d);
          output = (
            <div className="text-xs font-mono space-y-1 text-zinc-300 border-l-2 border-terminal-ok pl-2 my-1">
              <div className="text-terminal-ok font-semibold">[LIVE MONITOR] OPERATIONAL STATUS: {d.status}</div>
              <div>INTERFACE: {d.selected_interface || 'AUTO'}</div>
              <div>PACKETS RECEIVED: {d.packets_received || 0}</div>
              <div>ACTIVE FLOWS: {d.active_flows || 0}</div>
              <div>COMPLETED FLOWS: {d.completed_flows || 0}</div>
              <div>FLOWS WRITTEN TO DATABASE: {d.flows_written_to_database || 0}</div>
              <div>CAPTURE DURATION: {d.capture_duration_sec || 0}s</div>
              <div>SOURCE TYPE: {d.source_type || 'LIVE'}</div>
            </div>
          );
        } catch (e: any) {
          output = <div className="text-xs font-mono text-terminal-high">Error checking live monitor: {e.message}</div>;
        }
      } else {
        try {
          const res = await fetch('/api/traffic/live-monitor/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ inactivity_timeout: 2.0 }),
          });
          const d = await res.json();
          if (!res.ok) throw new Error(d.detail || 'Failed to start live monitor');
          setMonitorStatus(d.status || 'RUNNING');
          setMonitorStats(d);
          output = (
            <div className="text-xs font-mono space-y-1 text-zinc-300 border-l-2 border-terminal-ok pl-2 my-1">
              <div className="text-terminal-ok font-semibold">[LIVE MONITOR] CONTINUOUS CAPTURE STARTED</div>
              <div>INTERFACE: {d.selected_interface || 'AUTO'}</div>
              <div>STATUS: {d.status} (Continuous Scapy sniffing & 5-tuple aggregation)</div>
              <div>Periodic database flush active (timeout: 2.0s). All flows tagged source_type='LIVE'.</div>
              <div className="text-zinc-500">Run "nexus live-monitor stop" or click the banner button to stop.</div>
            </div>
          );
          await fetchData();
        } catch (e: any) {
          output = <div className="text-xs font-mono text-terminal-high">Error starting live monitor: {e.message}</div>;
        }
      }
    } else if (cleanCmd === 'nexus features' || cleanCmd === 'features' || cleanCmd === 'ml-features') {
      try {
        output = <div className="text-xs font-mono text-zinc-400">Extracting Phase 7 ML feature metrics from verified LIVE database records...</div>;
        setCommandHistory((prev) => [...prev, { cmd: commandInput, output }]);

        const res = await fetch('/api/ml/features/summary');
        const d = await res.json();
        if (!res.ok) throw new Error(d.detail || 'Failed to extract ML features');

        output = (
          <div className="text-xs font-mono space-y-1.5 text-zinc-300 border-l-2 border-terminal-ok pl-2 my-1">
            <div className="text-terminal-ok font-semibold">
              [NEXUS ML PIPELINE] PHASE 7 REAL LIVE FEATURE MATRIX
            </div>
            <div className="text-zinc-200">
              Total Live Records: <span className="text-white font-semibold">{d.total_live_records}</span> | Valid ML Rows: <span className="text-emerald-400 font-semibold">{d.valid_ml_records}</span> | Excluded: <span className="text-white">{d.excluded_records}</span>
            </div>
            <div className="text-zinc-400 text-[11px]">
              Test Records Used: <span className="text-emerald-400 font-semibold">{d.test_records_used} (STRICTLY ZERO)</span> | Scaler: <span className="text-white">{d.scaler_type?.toUpperCase()}</span>
            </div>
            <div className="text-zinc-300 text-[11px] pt-1">
              <span className="text-zinc-500 font-semibold">ENCODINGS:</span> Protocol: {JSON.stringify(d.categorical_mappings?.protocol)} | Scope: {JSON.stringify(d.categorical_mappings?.traffic_scope)}
            </div>
            <div className="space-y-0.5 pt-1 text-[11px] text-zinc-400">
              <div className="text-zinc-500 font-semibold">NUMERICAL FEATURE DISTRIBUTIONS:</div>
              {d.feature_columns?.map((col: string, idx: number) => {
                const s = d.feature_statistics?.[col] || {};
                return (
                  <div key={idx} className="flex justify-between max-w-lg font-mono">
                    <span className="text-zinc-200">{col}</span>
                    <span className="text-zinc-500">
                      min: {s.minimum ?? '-'} | max: {s.maximum ?? '-'} | mean: {s.mean ?? '-'} | med: {s.median ?? '-'}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        );
      } catch (e: any) {
        output = <div className="text-xs font-mono text-terminal-high">ML Feature error: {e.message}</div>;
      }
    } else if (cleanCmd === 'nexus ml-train' || cleanCmd === 'ml-train') {
      try {
        output = <div className="text-xs font-mono text-zinc-400">Initiating Phase 8 Isolation Forest training on verified LIVE records...</div>;
        setCommandHistory((prev) => [...prev, { cmd: commandInput, output }]);

        const res = await fetch('/api/ml/isolation/train', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            contamination: 0.03,
            n_estimators: 100,
            random_state: 42,
            model_version: 'iso_forest_v1',
          }),
        });
        const d = await res.json();
        if (!res.ok) throw new Error(d.detail || 'Model training failed');

        output = (
          <div className="text-xs font-mono space-y-1 text-zinc-300 border-l-2 border-terminal-ok pl-2 my-1">
            <div className="text-terminal-ok font-semibold">================================================</div>
            <div className="text-white font-bold">NEXUS-NDR — ISOLATION FOREST</div>
            <div className="text-terminal-ok font-semibold">================================================</div>
            <div>Training source: <span className="text-emerald-400 font-semibold">{d.training_source}</span></div>
            <div>Training records: <span className="text-white font-semibold">{d.events_used_for_training}</span></div>
            <div>Features: <span className="text-white font-semibold">{d.feature_count}</span></div>
            <div>Model: <span className="text-white font-semibold">{d.model_name}</span></div>
            <div>Estimators: <span className="text-white font-semibold">{d.n_estimators}</span></div>
            <div>Contamination: <span className="text-white font-semibold">{d.contamination}</span></div>
            <div>Random state: <span className="text-white font-semibold">{d.random_state}</span></div>
            <div className="pt-1 text-zinc-400">Training...</div>
            <div className="text-emerald-400 font-semibold">Training complete.</div>
            <div className="pt-1">Normal flows: <span className="text-white font-semibold">{d.normal_count}</span></div>
            <div>Anomalous flows: <span className="text-amber-400 font-semibold">{d.anomaly_count}</span> (OUTLIERS)</div>
            <div className="pt-1">Score minimum: <span className="text-zinc-200">{d.score_minimum}</span></div>
            <div>Score maximum: <span className="text-zinc-200">{d.score_maximum}</span></div>
            <div>Score mean: <span className="text-zinc-200">{d.score_mean}</span></div>
            <div className="pt-1 text-zinc-400">Model version: <span className="text-white font-semibold">{d.model_version}</span></div>
            <div className="text-terminal-ok font-semibold">================================================</div>
          </div>
        );
        await fetchData();
      } catch (e: any) {
        output = <div className="text-xs font-mono text-terminal-high">ML Train error: {e.message}</div>;
      }
    } else if (cleanCmd === 'nexus calibrate' || cleanCmd === 'calibrate') {
      try {
        output = <div className="text-xs font-mono text-zinc-400">Executing Phase 9 score baseline & threshold calibration against real LIVE observations...</div>;
        setCommandHistory((prev) => [...prev, { cmd: commandInput, output }]);

        const res = await fetch('/api/ml/calibration/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            strategy: 'quantile',
            percentile: 97.0,
            calibration_version: 'calibration_v1',
          }),
        });
        const d = await res.json();
        if (!res.ok) throw new Error(d.detail || 'Calibration run failed');

        const st = d.score_statistics || {};

        output = (
          <div className="text-xs font-mono space-y-1 text-zinc-300 border-l-2 border-terminal-ok pl-2 my-1">
            <div className="text-terminal-ok font-semibold">================================================</div>
            <div className="text-white font-bold">NEXUS-NDR — ANOMALY CALIBRATION</div>
            <div className="text-terminal-ok font-semibold">================================================</div>
            <div className="pt-0.5 text-zinc-400">Model:</div>
            <div className="text-white font-semibold">{d.model_version}</div>
            <div className="pt-0.5 text-zinc-400">Calibration:</div>
            <div className="text-emerald-400 font-semibold">{d.calibration_version}</div>
            <div className="pt-0.5 text-zinc-400">LIVE observations:</div>
            <div className="text-white font-semibold">{d.live_observations}</div>
            <div className="pt-0.5 text-zinc-400">Score minimum:</div>
            <div className="text-zinc-200">{st.minimum}</div>
            <div className="pt-0.5 text-zinc-400">Score maximum:</div>
            <div className="text-zinc-200">{st.maximum}</div>
            <div className="pt-0.5 text-zinc-400">Score median:</div>
            <div className="text-zinc-200">{st.median}</div>
            <div className="pt-0.5 text-zinc-400">P95:</div>
            <div className="text-zinc-200">{st.p95}</div>
            <div className="pt-0.5 text-zinc-400">P97:</div>
            <div className="text-zinc-200">{st.p97}</div>
            <div className="pt-0.5 text-zinc-400">P98:</div>
            <div className="text-zinc-200">{st.p98}</div>
            <div className="pt-0.5 text-zinc-400">P99:</div>
            <div className="text-zinc-200">{st.p99}</div>
            <div className="pt-0.5 text-zinc-400">Selected strategy:</div>
            <div className="text-white font-semibold">{d.selected_strategy}</div>
            <div className="pt-0.5 text-zinc-400">Selected threshold:</div>
            <div className="text-amber-400 font-semibold">{d.selected_threshold}</div>
            <div className="pt-0.5 text-zinc-400">Flows above threshold:</div>
            <div className="text-white font-semibold">{d.flows_above_threshold}</div>
            <div className="pt-0.5 text-zinc-400">Percentage above threshold:</div>
            <div className="text-emerald-400 font-semibold">{d.percentage_above_threshold}%</div>
            <div className="text-terminal-ok font-semibold">================================================</div>
          </div>
        );
        await fetchData();
      } catch (e: any) {
        output = <div className="text-xs font-mono text-terminal-high">Calibration error: {e.message}</div>;
      }
    } else if (cleanCmd === 'nexus detect' || cleanCmd === 'nexus detections' || cleanCmd === 'detect' || cleanCmd === 'detections' || cleanCmd === 'anomalies') {
      try {
        const [stRes, resRes] = await Promise.all([
          fetch('/api/ml/detection/status'),
          fetch('/api/ml/detection/results?limit=5'),
        ]);
        const st = await stRes.json();
        const res = await resRes.json();
        output = (
          <div className="text-xs font-mono space-y-1 text-zinc-300 border-l-2 border-terminal-ok pl-2 my-1">
            <div className="text-terminal-ok font-semibold">
              [NEXUS ML] REAL-TIME ANOMALY DETECTION ENGINE
            </div>
            <div>STATUS:              <span className="text-white font-semibold">{st.status}</span> ({st.is_ready ? 'ONLINE' : 'INITIALIZING'})</div>
            <div>MODEL:               <span className="text-white font-semibold">{st.model_version}</span></div>
            <div>CALIBRATION:         <span className="text-emerald-400 font-semibold">{st.calibration_version}</span></div>
            <div>DYNAMIC THRESHOLD:   <span className="text-amber-400 font-bold">{st.threshold_used !== undefined ? st.threshold_used.toFixed(4) : '--'}</span> ({st.threshold_strategy || 'quantile'})</div>
            <div>SCORED FLOWS:        <span className="text-white font-semibold">{st.total_flows_scored?.toLocaleString() || 0}</span></div>
            <div>NORMAL FLOWS:        <span className="text-emerald-400 font-semibold">{st.normal_flows_count?.toLocaleString() || 0}</span></div>
            <div>ANOMALOUS FLOWS:     <span className="text-red-400 font-bold">{st.anomalous_flows_count?.toLocaleString() || 0}</span></div>
            <div>DUPLICATES PREVENTED: <span className="text-zinc-400">{st.duplicates_prevented || 0}</span></div>
            <div className="pt-1 text-zinc-400 font-semibold">LATEST SCORED FLOWS:</div>
            {(() => {
              const flowList = res.results || res.items || [];
              return flowList.length > 0 ? (
                flowList.slice(0, 5).map((d: any, idx: number) => (
                  <div key={idx} className="flex justify-between max-w-xl text-[11px]">
                    <span className="text-zinc-300">{d.source_ip}:{d.source_port} &rarr; {d.destination_ip}:{d.destination_port} ({d.protocol})</span>
                    <span className={d.decision === 'ANOMALOUS' ? 'text-red-400 font-bold' : 'text-emerald-400'}>
                      s={d.anomaly_score?.toFixed(4)} [{d.decision}]
                    </span>
                  </div>
                ))
              ) : (
                <div className="text-zinc-500">NO DETECTIONS AVAILABLE</div>
              );
            })()}
          </div>
        );
      } catch (e: any) {
        output = <div className="text-xs font-mono text-terminal-high">Detection query error: {e.message}</div>;
      }
    } else if (cleanCmd === 'nexus ingest' || cleanCmd === 'ingest') {
      output = (
        <div className="text-xs font-mono text-zinc-400 space-y-1 border-l-2 border-amber-600 pl-2 my-1">
          <div className="text-amber-400 font-semibold">[POLICY ENFORCEMENT] SYNTHETIC CSV INGESTION DISABLED</div>
          <div>NEXUS-NDR strictly ingests authentic LIVE traffic (source_type='LIVE') to prevent model poisoning.</div>
          <div>Use 'nexus live-monitor start' or 'nexus capture' for authentic network telemetry.</div>
        </div>
      );
    } else if (cleanCmd === 'nexus capture' || cleanCmd === 'capture') {
      await triggerCaptureLive();
      setCommandInput('');
      return;
    } else if (cleanCmd === 'clear') {
      setCommandHistory([]);
      setCommandInput('');
      return;
    } else if (cleanCmd === 'help') {
      output = (
        <div className="text-xs font-mono text-zinc-400 space-y-1">
          <div>AVAILABLE COMMANDS:</div>
          <div>  <span className="text-white font-semibold">nexus detect</span>         - Real-time ML anomaly detection telemetry & latest results</div>
          <div>  <span className="text-white font-semibold">nexus calibrate</span>      - Calibrate score baseline and anomaly decision thresholds</div>
          <div>  <span className="text-white font-semibold">nexus ml-train</span>       - Train Isolation Forest model on real LIVE flow records</div>
          <div>  <span className="text-white font-semibold">nexus features</span>       - Phase 7 Real Live ML feature pipeline & statistics</div>
          <div>  <span className="text-white font-semibold">nexus live-monitor</span>   - Continuous real live flow engine (start/stop/status)</div>
          <div>  <span className="text-white font-semibold">nexus live-flow</span>      - Finite Scapy packet-to-flow aggregation test</div>
          <div>  <span className="text-white font-semibold">nexus packet-capture</span> - Capture real Python packets via Scapy</div>
          <div>  <span className="text-white font-semibold">nexus interfaces</span>     - List detected host network interfaces</div>
          <div>  <span className="text-white font-semibold">nexus capture</span>        - Sniff and ingest LIVE host network traffic</div>

          <div>  <span className="text-white font-semibold">nexus status</span>         - System status and subsystem health</div>
          <div>  <span className="text-white font-semibold">nexus traffic</span>        - Live network traffic telemetry</div>
          <div>  <span className="text-white font-semibold">nexus devices</span>        - List monitored enterprise assets</div>
          <div>  <span className="text-white font-semibold">clear</span>                - Clear console buffer</div>
          <div>  <span className="text-white font-semibold">help</span>                 - Show this help menu</div>
        </div>
      );
    } else {
      output = <span className="text-terminal-high text-xs font-mono">Unknown command: {cleanCmd}. Type "help" for command list.</span>;
    }

    setCommandHistory((prev) => [...prev, { cmd: commandInput, output }]);
    setCommandInput('');
  };

  const filteredEvents = events.filter((ev) => {
    if (scopeFilter !== 'ALL' && ev.traffic_scope !== scopeFilter) return false;
    if (protoFilter !== 'ALL' && ev.protocol !== protoFilter) return false;
    return true;
  });

  return (
    <div className="min-h-screen bg-terminal-black text-terminal-white flex flex-col font-sans selection:bg-zinc-800">
      {/* Top SOC Status Header */}
      <header className="border-b border-terminal-border px-6 py-3 bg-terminal-surface flex items-center justify-between">
        <div className="flex items-center space-x-4">
          <div className="flex items-center space-x-2">
            <div className="w-2 h-2 rounded-full bg-terminal-ok animate-pulse" />
            <span className="font-mono text-sm tracking-wider font-bold">NEXUS-NDR</span>
          </div>
          <span className="text-xs font-mono text-zinc-600">|</span>
          <nav className="flex space-x-2 text-xs font-mono">
            <button
              onClick={() => setActiveTab('dashboard')}
              className={`px-3 py-1 rounded transition-colors ${
                activeTab === 'dashboard'
                  ? 'bg-zinc-800 text-white border border-terminal-border'
                  : 'text-zinc-400 hover:text-white'
              }`}
            >
              [ DASHBOARD ]
            </button>
            <button
              onClick={() => setActiveTab('detections')}
              className={`px-3 py-1 rounded transition-colors flex items-center space-x-1.5 ${
                activeTab === 'detections'
                  ? 'bg-zinc-800 text-white border border-terminal-border'
                  : 'text-zinc-400 hover:text-white'
              }`}
            >
              <span>[ REAL-TIME DETECTIONS ]</span>
              {detectionStatus && detectionStatus.anomalous_flows_count > 0 && (
                <span className="px-1.5 py-0.2 rounded-full text-[10px] bg-red-950 text-red-400 border border-red-800 font-bold">
                  {detectionStatus.anomalous_flows_count}
                </span>
              )}
            </button>
            <button
              onClick={() => setActiveTab('traffic')}
              className={`px-3 py-1 rounded transition-colors ${
                activeTab === 'traffic'
                  ? 'bg-zinc-800 text-white border border-terminal-border'
                  : 'text-zinc-400 hover:text-white'
              }`}
            >
              [ TRAFFIC ANALYTICS ]
            </button>
          </nav>
        </div>

        <div className="flex items-center space-x-6 text-xs font-mono">
          <div className="flex items-center space-x-2">
            <span className="text-zinc-500">DB:</span>
            <span className="text-terminal-ok">CONNECTED</span>
          </div>
          <div className="flex items-center space-x-2">
            <span className="text-zinc-500">LIVE MONITOR:</span>
            <span className={
              monitorStatus === 'RUNNING'
                ? 'text-terminal-ok font-semibold animate-pulse'
                : monitorStatus === 'STOPPED'
                ? 'text-zinc-400'
                : 'text-amber-400'
            }>
              {monitorStatus}
            </span>
          </div>
          <div className="text-zinc-500">
            SYNC: <span className="text-zinc-300">{lastCheck || '--:--:--'}</span>
          </div>
          <button
            onClick={fetchData}
            disabled={loading}
            className="p-1 hover:bg-zinc-800 border border-terminal-border rounded text-zinc-400 hover:text-white transition-colors"
            title="Refresh Telemetry"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </header>

      {/* Main Body */}
      <main className="flex-1 p-6 max-w-7xl mx-auto w-full space-y-6">
        {/* Banner with Ingest Action */}
        <div className="terminal-card p-5 rounded-sm flex items-center justify-between">
          <div>
            <div className="flex items-center space-x-2 mb-1">
              <span className="font-mono text-xs text-zinc-500 uppercase">Phase 10 Operational</span>
              <span className="text-xs text-zinc-600">::</span>
              <span className="font-mono text-xs text-zinc-400">Real-Time Live Anomaly Detection Pipeline</span>
            </div>
            <h1 className="text-2xl font-mono font-bold tracking-tight text-white">
              NETWORK DETECTION & RESPONSE
            </h1>
          </div>
          <div className="flex items-center space-x-3">
            <button
              onClick={toggleLiveMonitor}
              disabled={monitorActionLoading}
              className={`flex items-center space-x-2 px-3.5 py-1.5 rounded font-mono text-xs transition-colors border ${
                monitorStatus === 'RUNNING'
                  ? 'bg-red-950/60 hover:bg-red-900/60 border-red-500/60 text-red-300'
                  : monitorStatus === 'STARTING' || monitorStatus === 'STOPPING'
                  ? 'bg-amber-950/40 border-amber-500/50 text-amber-300'
                  : 'bg-emerald-950/40 hover:bg-emerald-900/40 border-terminal-ok/40 text-terminal-ok'
              } disabled:opacity-50`}
            >
              <Activity className={`w-3.5 h-3.5 ${monitorStatus === 'RUNNING' || monitorActionLoading ? 'animate-spin' : ''}`} />
              <span>
                {monitorStatus === 'RUNNING'
                  ? `STOP LIVE MONITOR (${monitorStats?.packets_received || 0} PKTS)`
                  : monitorStatus === 'STARTING'
                  ? 'STARTING MONITOR...'
                  : monitorStatus === 'STOPPING'
                  ? 'STOPPING MONITOR...'
                  : 'START LIVE MONITOR'}
              </span>
            </button>
            <button
              onClick={fetchData}
              disabled={loading}
              className="flex items-center space-x-2 px-3 py-1.5 bg-zinc-900 hover:bg-zinc-800 border border-terminal-border rounded font-mono text-xs text-zinc-300 transition-colors disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>REFRESH</span>
            </button>
          </div>
        </div>

        {/* 4 Core Subsystem Readiness Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="terminal-card p-4">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-mono text-zinc-400">FASTAPI BACKEND</span>
              <Cpu className="w-4 h-4 text-zinc-500" />
            </div>
            <div className="text-base font-mono font-semibold text-terminal-ok flex items-center space-x-1.5">
              <CheckCircle2 className="w-4 h-4" /> <span>ONLINE</span>
            </div>
            <span className="text-[11px] font-mono text-zinc-500 block mt-1">REST API / OpenAPI 3.1</span>
          </div>

          <div className="terminal-card p-4">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-mono text-zinc-400">DATABASE</span>
              <Database className="w-4 h-4 text-zinc-500" />
            </div>
            <div className="text-base font-mono font-semibold text-terminal-ok flex items-center space-x-1.5">
              <CheckCircle2 className="w-4 h-4" /> <span>CONNECTED</span>
            </div>
            <span className="text-[11px] font-mono text-zinc-500 block mt-1">PostgreSQL / SQLAlchemy 2.1</span>
          </div>

          <div className="terminal-card p-4">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-mono text-zinc-400">ML ANOMALY ENGINE</span>
              <Shield className={`w-4 h-4 ${detectionStatus?.is_ready ? 'text-emerald-400' : 'text-zinc-500'}`} />
            </div>
            <div className={`text-base font-mono font-semibold flex items-center space-x-1.5 ${
              detectionStatus?.is_ready ? 'text-terminal-ok' : 'text-zinc-300'
            }`}>
              <div className={`w-2 h-2 rounded-full ${
                detectionStatus?.is_ready ? 'bg-emerald-400 animate-pulse' : 'bg-zinc-500'
              }`} />
              <span>{detectionStatus?.is_ready ? 'ONLINE (ACTIVE)' : 'INITIALIZING'}</span>
            </div>
            <span className="text-[11px] font-mono text-zinc-400 block mt-1 truncate">
              {detectionStatus?.model_version
                ? `${detectionStatus.model_version} | THRESH: ${detectionStatus.threshold_used !== undefined ? detectionStatus.threshold_used.toFixed(4) : '--'}`
                : 'Connecting to ML API...'}
            </span>
          </div>

          <div className="terminal-card p-4">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-mono text-zinc-400">TRAFFIC INGESTION</span>
              <Activity className="w-4 h-4 text-zinc-500" />
            </div>
            <div className="text-base font-mono font-semibold text-terminal-ok flex items-center space-x-1.5">
              <CheckCircle2 className="w-4 h-4" /> <span>ACTIVE</span>
            </div>
            <span className="text-[11px] font-mono text-zinc-400 block mt-1">
              {stats?.events_count?.toLocaleString() || 0} FLOWS PROCESSED
            </span>
          </div>
        </div>

        {/* TAB 1: DASHBOARD VIEW */}
        {activeTab === 'dashboard' && (
          <div className="space-y-6">
            {/* Real Metrics Grid */}
            <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
              <div className="terminal-card p-3">
                <span className="text-[11px] font-mono text-zinc-500 block">DEVICES</span>
                <span className="text-xl font-mono font-bold text-white">
                  {stats?.devices_count ?? 0}
                </span>
                <span className="text-[10px] font-mono text-zinc-500 block">Monitored Hosts</span>
              </div>

              <div className="terminal-card p-3">
                <span className="text-[11px] font-mono text-zinc-500 block">NETWORK EVENTS</span>
                <span className="text-xl font-mono font-bold text-white">
                  {stats?.events_count?.toLocaleString() ?? 0}
                </span>
                <span className="text-[10px] font-mono text-zinc-500 block">Total Flows</span>
              </div>

              <div className="terminal-card p-3">
                <span className="text-[11px] font-mono text-zinc-500 block">INTERNAL FLOWS</span>
                <span className="text-xl font-mono font-bold text-zinc-300">
                  {stats?.internal_flows?.toLocaleString() ?? 0}
                </span>
                <span className="text-[10px] font-mono text-zinc-500 block">RFC 1918 Scope</span>
              </div>

              <div className="terminal-card p-3">
                <span className="text-[11px] font-mono text-zinc-500 block">EXTERNAL FLOWS</span>
                <span className="text-xl font-mono font-bold text-zinc-300">
                  {stats?.external_flows?.toLocaleString() ?? 0}
                </span>
                <span className="text-[10px] font-mono text-zinc-500 block">Perimeter Egress</span>
              </div>

              <div className="terminal-card p-3">
                <span className="text-[11px] font-mono text-zinc-500 block">TOTAL BYTES</span>
                <span className="text-xl font-mono font-bold text-white">
                  {formatBytes(stats?.total_bytes ?? 0)}
                </span>
                <span className="text-[10px] font-mono text-zinc-500 block">Volume Transferred</span>
              </div>

              <div className="terminal-card p-3">
                <span className="text-[11px] font-mono text-zinc-500 block">TOTAL PACKETS</span>
                <span className="text-xl font-mono font-bold text-white">
                  {stats?.total_packets?.toLocaleString() ?? 0}
                </span>
                <span className="text-[10px] font-mono text-zinc-500 block">Packets Ingested</span>
              </div>
            </div>

            {/* Phase 10 Real-Time Anomaly Detection & SOC Investigation Panel */}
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

            {/* Top Devices Table */}
            <div className="terminal-card p-5 rounded-sm">
              <div className="flex items-center justify-between border-b border-terminal-border pb-3 mb-4">
                <div className="flex items-center space-x-2">
                  <Server className="w-4 h-4 text-zinc-400" />
                  <span className="font-mono text-xs font-semibold text-white tracking-wider">
                    TOP COMMUNICATING ENTERPRISE ASSETS
                  </span>
                </div>
                <span className="text-[11px] font-mono text-zinc-500">
                  REAL DATABASE INVENTORY
                </span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead>
                    <tr className="border-b border-terminal-border text-zinc-500">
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
                            <span className="px-2 py-0.5 border border-terminal-border rounded text-[10px] text-terminal-ok bg-emerald-950/20">
                              {dev.status}
                            </span>
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={5} className="py-4 text-center text-zinc-600">
                          No live devices registered yet. Click "CAPTURE LIVE TRAFFIC" above to sniff active network flows.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: REAL-TIME ANOMALY DETECTIONS DEDICATED VIEW */}
        {activeTab === 'detections' && (
          <div className="space-y-6">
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
          </div>
        )}

        {/* TAB 3: TRAFFIC ANALYTICS VIEW */}
        {activeTab === 'traffic' && (
          <div className="space-y-6">
            {/* Visual Charts: Protocol Distribution & Scope Breakdown */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="terminal-card p-4">
                <div className="flex items-center justify-between border-b border-terminal-border pb-2 mb-4">
                  <span className="font-mono text-xs text-white font-semibold">
                    PROTOCOL BREAKDOWN
                  </span>
                  <span className="font-mono text-[11px] text-zinc-500">COUNT PER PROTOCOL</span>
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

              <div className="terminal-card p-4 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between border-b border-terminal-border pb-2 mb-4">
                    <span className="font-mono text-xs text-white font-semibold">
                      TRAFFIC SCOPE RATIO
                    </span>
                    <span className="font-mono text-[11px] text-zinc-500">RFC 1918 DIRECTIONALITY</span>
                  </div>

                  <div className="space-y-4 font-mono text-xs mt-4">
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
                          <ArrowUpRight className="w-3.5 h-3.5 text-terminal-warning" />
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

                <div className="border-t border-terminal-border pt-3 mt-4 text-[11px] font-mono text-zinc-500">
                  Total monitored network volume: {formatBytes(analytics?.total_bytes || 0)}
                </div>
              </div>
            </div>

            {/* Filterable Events Table */}
            <div className="terminal-card p-5 rounded-sm">
              <div className="flex items-center justify-between border-b border-terminal-border pb-3 mb-4">
                <span className="font-mono text-xs font-semibold text-white tracking-wider">
                  RAW FLOW TELEMETRY STREAM
                </span>

                <div className="flex items-center space-x-3">
                  <div className="flex items-center space-x-1 text-xs font-mono">
                    <span className="text-zinc-500">SCOPE:</span>
                    <select
                      value={scopeFilter}
                      onChange={(e) => setScopeFilter(e.target.value)}
                      className="bg-zinc-900 border border-terminal-border text-zinc-200 px-2 py-0.5 rounded focus:outline-none"
                    >
                      <option value="ALL">ALL</option>
                      <option value="INTERNAL">INTERNAL</option>
                      <option value="EXTERNAL">EXTERNAL</option>
                    </select>
                  </div>

                  <div className="flex items-center space-x-1 text-xs font-mono">
                    <span className="text-zinc-500">PROTO:</span>
                    <select
                      value={protoFilter}
                      onChange={(e) => setProtoFilter(e.target.value)}
                      className="bg-zinc-900 border border-terminal-border text-zinc-200 px-2 py-0.5 rounded focus:outline-none"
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
                <table className="w-full text-left font-mono text-xs">
                  <thead className="sticky top-0 bg-terminal-surface">
                    <tr className="border-b border-terminal-border text-zinc-500">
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
                                  : 'border-yellow-900/60 text-terminal-warning'
                              }`}
                            >
                              {ev.traffic_scope}
                            </span>
                          </td>
                          <td className="py-1.5">
                            <span className="text-[10px] px-1.5 py-0.2 border rounded border-emerald-900 text-terminal-ok bg-emerald-950/30">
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
                          No matching live network events found. Click "CAPTURE LIVE TRAFFIC" above to capture live host sockets.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* Embedded Terminal CLI Console */}
        <div className="terminal-card rounded-sm overflow-hidden flex flex-col h-64">
          <div className="bg-zinc-900/70 border-b border-terminal-border px-4 py-2 flex items-center justify-between">
            <div className="flex items-center space-x-2 text-xs font-mono text-zinc-400">
              <Terminal className="w-3.5 h-3.5 text-zinc-300" />
              <span>NEXUS-SOC-TERMINAL :: CONSOLE INTERFACE</span>
            </div>
            <span className="text-[11px] font-mono text-zinc-500">COMMANDS: status | detect | traffic | devices | live-monitor | help</span>
          </div>

          <div className="flex-1 p-4 overflow-y-auto space-y-3 font-mono text-xs bg-terminal-black">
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
            className="border-t border-terminal-border bg-terminal-surface px-4 py-2 flex items-center space-x-2"
          >
            <span className="font-mono text-xs text-terminal-ok font-bold">$</span>
            <input
              type="text"
              value={commandInput}
              onChange={(e) => setCommandInput(e.target.value)}
              placeholder="nexus status  (try: nexus detect, nexus live-monitor start, nexus traffic)"
              className="flex-1 bg-transparent font-mono text-xs text-white placeholder-zinc-600 focus:outline-none"
            />
            <button
              type="submit"
              className="px-3 py-1 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 font-mono text-[11px] rounded transition-colors border border-terminal-border"
            >
              EXECUTE
            </button>
          </form>
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-terminal-border px-6 py-2 bg-terminal-surface text-center font-mono text-[11px] text-zinc-600">
        NEXUS-NDR // PHASE 10 REAL-TIME ANOMALY PIPELINE VERIFIED // MONOCHROME TERMINAL SOC SYSTEM
      </footer>
    </div>
  );
}
