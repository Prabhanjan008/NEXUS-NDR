import React, { useState, useEffect, useCallback } from 'react';
import {
  Play,
  Square,
  Radio,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Globe,
  Cloud,
  Code2,
  MessageSquare,
  Monitor,
  AppWindow,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { GlowCard } from '@/components/ui/interactive-tech-stack-bento-grid-with-hover-effects';

interface LiveAppSummary {
  app_name: string;
  exe: string;
  category: string;
  connection_count: number;
  destinations: string[];
  ips?: string[];
  services: string[];
  suspicious_count: number;
  sample_ip: string;
  started_at?: string;
}

interface LiveAppConnection {
  id: string;
  pid: number;
  exe: string;
  app_name: string;
  category: string;
  remote_ip: string;
  remote_port: number;
  remote_name: string;
  service: string;
  state: string;
  reputation: string;
  policy: string;
  verdict: string;
  started_at?: string;
}

interface LiveScanPanelProps {
  monitorStatus: 'RUNNING' | 'STOPPED';
  monitorLoading: boolean;
  onToggleMonitor: (iface?: string) => void;
  monitorData: any;
  sessionInfo: {
    flow_count?: number;
    normal_count?: number;
    anomalous_count?: number;
    packet_count?: number;
    byte_count?: number;
    duration_seconds?: number;
    interface?: string | null;
  } | null;
  detectionResults: Array<{
    id: string;
    timestamp: string | null;
    source_ip: string;
    source_name?: string;
    source_port: number;
    destination_ip: string;
    destination_name?: string;
    destination_port: number;
    service_name?: string;
    protocol: string;
    packet_count: number;
    byte_count: number;
    decision: 'ANOMALOUS' | 'NORMAL';
    attack_label?: string;
  }>;
  onRefresh: () => void;
  onQuickTrust?: (ip: string) => void;
  onQuickBlock?: (ip: string) => void;
  loading: boolean;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

function formatLocalTime(ts?: string | null): string {
  if (!ts) return '--';
  const normalized = ts.endsWith('Z') || /[+-]\d\d:\d\d$/.test(ts) ? ts : `${ts}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function CategoryIcon({ category }: { category: string }) {
  if (category === 'Browser') return <Globe className="w-4 h-4 text-sky-300" />;
  if (category === 'Cloud Sync') return <Cloud className="w-4 h-4 text-indigo-300" />;
  if (category === 'Developer') return <Code2 className="w-4 h-4 text-emerald-300" />;
  if (category === 'Messaging') return <MessageSquare className="w-4 h-4 text-fuchsia-300" />;
  if (category === 'System') return <Monitor className="w-4 h-4 text-slate-400" />;
  return <AppWindow className="w-4 h-4 text-amber-300" />;
}

export const LiveScanPanel: React.FC<LiveScanPanelProps> = ({
  monitorStatus,
  monitorLoading,
  onToggleMonitor,
  monitorData,
  sessionInfo,
  detectionResults,
  onRefresh,
  onQuickTrust,
  onQuickBlock,
  loading,
}) => {
  const [viewMode, setViewMode] = useState<'APPS' | 'PACKETS'>('APPS');
  const [appsData, setAppsData] = useState<{
    total_apps: number;
    total_connections: number;
    suspicious_connections: number;
    apps: LiveAppSummary[];
    connections: LiveAppConnection[];
    scanned_at: string;
  } | null>(null);
  const [appsLoading, setAppsLoading] = useState(false);

  const isRunning = monitorStatus === 'RUNNING';

  const fetchLiveApps = useCallback(async (force = false) => {
    setAppsLoading(true);
    try {
      const res = await fetch(`/api/live/apps?refresh=${force ? 'true' : 'false'}`);
      if (res.ok) setAppsData(await res.json());
    } finally {
      setAppsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchLiveApps(false);
    const id = window.setInterval(() => fetchLiveApps(false), 4000);
    return () => window.clearInterval(id);
  }, [fetchLiveApps]);

  const packetsLive = Math.max(monitorData?.packets_received ?? 0, sessionInfo?.packet_count ?? 0);
  const flowsScanned = sessionInfo?.flow_count ?? 0;

  return (
    <div className="space-y-6">
      {/* Top GlassWire-Style Live Status Card */}
      <GlowCard accent={isRunning ? 'emerald' : 'indigo'}>
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-5 pb-5 border-b border-white/10">
          <div className="flex items-start gap-4">
            <div
              className={`mt-0.5 flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border ${
                isRunning
                  ? 'border-emerald-400/50 bg-emerald-500/15 text-emerald-300'
                  : 'border-indigo-400/40 bg-indigo-500/15 text-indigo-300'
              }`}
            >
              <Radio className={`h-6 w-6 ${isRunning ? 'animate-pulse' : ''}`} />
            </div>
            <div>
              <h2 className="text-xl font-semibold text-white">
                Live Apps &amp; Network Scanner
              </h2>
              <p className="text-xs text-slate-400 mt-1">
                See which apps on your laptop are talking to the internet right now — plus turn on Deep AI Packet Scan to score every packet.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 text-xs font-medium shrink-0">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 border ${
                isRunning
                  ? 'border-emerald-400/40 bg-emerald-500/15 text-emerald-300'
                  : 'border-white/15 bg-white/5 text-slate-300'
              }`}
            >
              <span className={`h-2 w-2 rounded-full ${isRunning ? 'bg-emerald-400 animate-pulse' : 'bg-slate-400'}`} />
              {isRunning ? 'Deep Scan Active' : 'Apps Live · Deep Scan Idle'}
            </span>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-5">
          <div className="rounded-2xl border border-white/10 bg-black/35 p-4">
            <div className="text-xs text-slate-400">Apps Online Now</div>
            <div className="mt-1 text-2xl font-semibold text-white tabular-nums">
              {appsData?.total_apps ?? 0}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Active on this PC</div>
          </div>

          <div className="rounded-2xl border border-white/10 bg-black/35 p-4">
            <div className="text-xs text-slate-400">Live Connections</div>
            <div className="mt-1 text-2xl font-semibold text-sky-300 tabular-nums">
              {appsData?.total_connections ?? 0}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Updated {appsData?.scanned_at || '--'}</div>
          </div>

          <div className="rounded-2xl border border-white/10 bg-black/35 p-4">
            <div className="text-xs text-slate-400">Deep Packets Scanned</div>
            <div className="mt-1 text-2xl font-semibold text-emerald-300 tabular-nums">
              {packetsLive.toLocaleString()}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              {isRunning ? `${flowsScanned} flows checked` : 'Packet sniffer idle'}
            </div>
          </div>

          <div className="rounded-2xl border border-white/10 bg-black/35 p-4">
            <div className="text-xs text-slate-400">Suspicious</div>
            <div className={`mt-1 text-2xl font-semibold tabular-nums ${(appsData?.suspicious_connections ?? 0) > 0 ? 'text-rose-300' : 'text-emerald-300'}`}>
              {(appsData?.suspicious_connections ?? 0) + (sessionInfo?.anomalous_count ?? 0)}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Flagged connections</div>
          </div>
        </div>
      </GlowCard>

      {/* Switcher: Apps View (GlassWire style) vs Deep AI Packet Stream */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex rounded-full border border-white/15 bg-black/50 p-1 text-xs">
          <button
            type="button"
            onClick={() => setViewMode('APPS')}
            className={`px-4 py-1.5 rounded-full font-medium transition-colors cursor-pointer ${
              viewMode === 'APPS' ? 'bg-white text-slate-950' : 'text-slate-300 hover:text-white'
            }`}
          >
            Apps Using Internet ({appsData?.total_apps ?? 0})
          </button>
          <button
            type="button"
            onClick={() => setViewMode('PACKETS')}
            className={`px-4 py-1.5 rounded-full font-medium transition-colors cursor-pointer ${
              viewMode === 'PACKETS' ? 'bg-white text-slate-950' : 'text-slate-300 hover:text-white'
            }`}
          >
            Deep AI Packet Stream ({detectionResults.length})
          </button>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            fetchLiveApps(true);
            onRefresh();
          }}
          className="h-8 rounded-full border-white/15 text-xs gap-1.5"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${appsLoading || loading ? 'animate-spin' : ''}`} />
          Refresh
        </Button>
      </div>

      {/* VIEW 1: GLASSWIRE-STYLE APPS & WEBSITES */}
      {viewMode === 'APPS' && (
        <div className="space-y-5">
          {/* App Summary Cards */}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {(appsData?.apps || []).map((app) => (
              <div
                key={app.app_name}
                className="rounded-2xl border border-white/10 bg-[#0b0d15] p-4 flex flex-col justify-between gap-3 hover:border-white/20 transition-colors"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-white/10 bg-black/50">
                      <CategoryIcon category={app.category} />
                    </div>
                    <div>
                      <div className="text-sm font-semibold text-white">{app.app_name}</div>
                      <div className="text-[11px] text-slate-500 font-mono">
                        {app.exe}{app.started_at ? ` · Started ${app.started_at}` : ''}
                      </div>
                    </div>
                  </div>
                  <span className="px-2.5 py-0.5 rounded-full bg-white/10 text-[11px] font-mono text-slate-200">
                    {app.connection_count} conn
                  </span>
                </div>

                <div className="space-y-1.5">
                  <div className="text-[11px] text-slate-400">IP addresses &amp; destinations:</div>
                  <div className="flex flex-wrap gap-1.5">
                    {(() => {
                      const ipList = app.ips && app.ips.length > 0 ? app.ips : [app.sample_ip];
                      const uniqueDests = app.destinations.filter((dest) => !ipList.includes(dest));
                      return (
                        <>
                          {ipList.map((ip) => (
                            <span
                              key={ip}
                              className="text-[11px] font-mono px-2 py-0.5 rounded-md bg-cyan-500/10 border border-cyan-400/25 text-cyan-200"
                            >
                              {ip}
                            </span>
                          ))}
                          {uniqueDests.map((dest) => (
                            <span
                              key={dest}
                              className="text-[11px] px-2 py-0.5 rounded-md bg-black/50 border border-white/10 text-slate-300 truncate max-w-[180px]"
                            >
                              {dest}
                            </span>
                          ))}
                        </>
                      );
                    })()}
                  </div>
                </div>
              </div>
            ))}
          </div>

          {/* Clean Active Connections Table */}
          <div className="rounded-2xl border border-white/10 bg-[#0b0d15] overflow-hidden">
            <div className="border-b border-white/10 px-5 py-3.5 text-sm font-semibold text-white">
              Active Connections by App
            </div>
            <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-[#0b0d15] border-b border-white/10 text-slate-400">
                  <tr>
                    <th className="py-3 px-5 font-medium">App</th>
                    <th className="py-3 px-4 font-medium">Started</th>
                    <th className="py-3 px-4 font-medium">Connected To</th>
                    <th className="py-3 px-4 font-medium">Service</th>
                    <th className="py-3 px-5 text-right font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5">
                  {(appsData?.connections || []).map((c) => (
                    <tr key={c.id} className="hover:bg-white/[0.03]">
                      <td className="py-3 px-5">
                        <div className="font-medium text-white">{c.app_name}</div>
                        <div className="text-[10px] font-mono text-slate-500">{c.exe}</div>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                        {c.started_at || '--'}
                      </td>
                      <td className="py-3 px-4">
                        <div className="text-slate-200 font-medium">{c.remote_name}</div>
                        <div className="text-[10px] font-mono text-slate-500">
                          {c.remote_ip}:{c.remote_port}
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-sky-300">{c.service}</td>
                      <td className="py-3 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <span
                            className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium ${
                              c.verdict === 'SUSPICIOUS' || c.verdict === 'BLOCKED'
                                ? 'bg-rose-500/20 text-rose-300'
                                : c.verdict === 'SAFE'
                                ? 'bg-emerald-500/15 text-emerald-300'
                                : 'bg-white/10 text-slate-300'
                            }`}
                          >
                            {c.verdict === 'SAFE' ? 'Trusted' : c.verdict === 'NORMAL' ? 'Normal' : c.verdict}
                          </span>
                          {onQuickBlock && c.verdict !== 'BLOCKED' && c.reputation !== 'INTERNAL' && (
                            <button
                              type="button"
                              onClick={() => onQuickBlock(c.remote_ip)}
                              className="text-[10px] text-slate-400 hover:text-rose-300 cursor-pointer"
                            >
                              Block
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* VIEW 2: DEEP SCAPY AI PACKET STREAM */}
      {viewMode === 'PACKETS' && (
        <div className="rounded-2xl border border-white/10 bg-[#0b0d15] overflow-hidden">
          <div className="overflow-x-auto max-h-[500px] overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-[#0b0d15] border-b border-white/10 text-slate-400">
                <tr>
                  <th className="py-3 px-5 font-medium">Time</th>
                  <th className="py-3 px-4 font-medium">From</th>
                  <th className="py-3 px-4 font-medium">To</th>
                  <th className="py-3 px-3 font-medium">Size</th>
                  <th className="py-3 px-5 text-right font-medium">AI Verdict</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {detectionResults.length > 0 ? (
                  detectionResults.map((item) => {
                    const suspicious = item.decision === 'ANOMALOUS';
                    const targetIp =
                      item.destination_ip.startsWith('192.168.') || item.destination_ip.startsWith('10.')
                        ? item.source_ip
                        : item.destination_ip;
                    return (
                      <tr key={item.id} className={suspicious ? 'bg-rose-500/[0.06]' : 'hover:bg-white/[0.03]'}>
                        <td className="py-3 px-5 font-mono text-slate-400 whitespace-nowrap">
                          {formatLocalTime(item.timestamp)}
                        </td>
                        <td className="py-3 px-4">
                          <div className="text-white font-medium">{item.source_name || item.source_ip}</div>
                          <div className="font-mono text-[10px] text-slate-500">{item.source_ip}</div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="text-slate-200 font-medium">{item.destination_name || item.destination_ip}</div>
                          <div className="font-mono text-[10px] text-slate-500">
                            {item.destination_ip}:{item.destination_port} · {item.service_name || item.protocol}
                          </div>
                        </td>
                        <td className="py-3 px-3 font-mono text-slate-300 whitespace-nowrap">
                          {formatBytes(item.byte_count)}
                        </td>
                        <td className="py-3 px-5 text-right whitespace-nowrap">
                          {suspicious ? (
                            <div className="inline-flex items-center gap-1.5">
                              <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/20 px-2.5 py-0.5 text-[11px] font-medium text-rose-300">
                                <AlertTriangle className="h-3 w-3" />
                                {item.attack_label && item.attack_label !== 'Normal Baseline Traffic'
                                  ? item.attack_label
                                  : 'Suspicious'}
                              </span>
                              {onQuickTrust && (
                                <button
                                  type="button"
                                  onClick={() => onQuickTrust(targetIp)}
                                  className="px-2 py-0.5 rounded-full text-[10px] border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/20 cursor-pointer"
                                >
                                  Trust
                                </button>
                              )}
                              {onQuickBlock && (
                                <button
                                  type="button"
                                  onClick={() => onQuickBlock(targetIp)}
                                  className="px-2 py-0.5 rounded-full text-[10px] border border-rose-500/40 text-rose-300 hover:bg-rose-500/20 cursor-pointer"
                                >
                                  Block
                                </button>
                              )}
                            </div>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
                              <CheckCircle2 className="h-3 w-3" />
                              Safe
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                ) : (
                  <tr>
                    <td colSpan={5} className="py-14 text-center text-slate-400">
                      Click <strong>Start Deep Packet Scan</strong> above to watch live packet-by-packet AI scoring.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

export default LiveScanPanel;
