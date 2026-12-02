import { useEffect, useState } from "react";
import { GlowCard } from "@/components/ui/interactive-tech-stack-bento-grid-with-hover-effects";

interface LiveApp {
  app_name: string;
  exe?: string;
  category?: string;
  connection_count: number;
  destinations?: string[];
  ips?: string[];
  sample_ip?: string;
  suspicious_count?: number;
}

interface LiveAppsResponse {
  total_apps: number;
  total_connections: number;
  suspicious_connections?: number;
  apps: LiveApp[];
}

interface WifiDevice {
  ip: string;
  hostname?: string;
  vendor?: string;
  device_type?: string;
  is_self?: boolean;
  is_gateway?: boolean;
  trust_status?: string;
}

interface WifiResponse {
  total_devices: number;
  unknown_count: number;
  trusted_count?: number;
  devices: WifiDevice[];
}

export interface LiveOverviewProps {
  monitorStatus?: string;
  sessionInfo?: { packet_count?: number; flow_count?: number } | null;
  detectionResults?: Array<{
    id: string;
    timestamp?: string | null;
    source_ip: string;
    destination_ip: string;
    destination_port: number;
    anomaly_score: number;
    decision: string;
  }>;
  onSelectNav?: (nav: string) => void;
}

function useLive<T>(url: string, intervalMs: number): { data: T | null; error: boolean } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const r = await fetch(url);
        if (!r.ok) throw new Error("bad");
        const d = (await r.json()) as T;
        if (alive) {
          setData(d);
          setError(false);
        }
      } catch {
        if (alive) setError(true);
      }
    };
    load();
    const id = window.setInterval(load, intervalMs);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, [url, intervalMs]);

  return { data, error };
}

function formatLocalTime(ts?: string | null): string {
  if (!ts) return "";
  const normalized = ts.endsWith("Z") || /[+-]\d\d:\d\d$/.test(ts) ? ts : `${ts}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function Title({ children, right }: { children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <div className="mb-4 flex items-center justify-between gap-3">
      <h3 className="text-sm font-medium text-slate-300">{children}</h3>
      {right}
    </div>
  );
}

export default function LiveOverview({ monitorStatus = "STOPPED", sessionInfo, detectionResults = [], onSelectNav }: LiveOverviewProps) {
  const apps = useLive<LiveAppsResponse>("/api/live/apps", 5000);
  const wifi = useLive<WifiResponse>("/api/live/wifi-devices?probe=false", 10000);
  const classifier = useLive<Record<string, unknown>>("/api/threat/classifier/status", 30000);

  const verdicts = detectionResults.slice(0, 40);
  const suspiciousCount = verdicts.filter((v) => v.decision === "ANOMALOUS").length;
  const normalCount = verdicts.length - suspiciousCount;

  const isRunning = monitorStatus === "RUNNING";

  const [history, setHistory] = useState<number[]>([]);
  useEffect(() => {
    if (apps.data) setHistory((h) => [...h, apps.data!.total_connections].slice(-30));
  }, [apps.data]);
  const maxVal = Math.max(...history, 1);
  const minVal = Math.min(...history, 0);
  const span = Math.max(maxVal - minVal, 1);
  const chartPoints = history
    .map((v, i) => `${(i / Math.max(history.length - 1, 1)) * 100},${92 - ((v - minVal) / span) * 80}`)
    .join(" ");
  const topApps = (apps.data?.apps ?? []).slice(0, 8);
  const devices = (wifi.data?.devices ?? []).slice(0, 8);
  const unknown = wifi.data?.unknown_count ?? 0;
  const suspicious = apps.data?.suspicious_connections ?? 0;

  const headline =
    suspicious > 0
      ? `${suspicious} suspicious connection${suspicious === 1 ? "" : "s"} on this laptop`
      : unknown > 0
        ? `${unknown} unknown device${unknown === 1 ? "" : "s"} on your Wi-Fi`
        : "Nothing suspicious right now";

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div>
        <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-white">{headline}</h2>
        <p className="mt-1.5 text-sm text-slate-400">
          Real-time view of your apps, Wi-Fi devices, and live AI traffic checks.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 lg:col-span-12 lg:order-1">
          {[
            { label: "Apps online", value: apps.data?.total_apps, color: "text-cyan-300" },
            { label: "Connections", value: apps.data?.total_connections, color: "text-sky-300" },
            { label: "Wi-Fi devices", value: wifi.data?.total_devices, color: "text-emerald-300" },
            { label: "Unknown devices", value: wifi.data ? unknown : undefined, color: unknown > 0 ? "text-amber-300" : "text-emerald-300" },
          ].map((s) => (
            <div key={s.label} className="rounded-2xl border border-white/10 bg-white/[0.03] px-5 py-4">
              <div className="text-xs text-slate-400">{s.label}</div>
              <div className={`mt-1 text-3xl font-semibold tabular-nums ${s.color}`}>{s.value ?? "–"}</div>
            </div>
          ))}
        </div>

        <GlowCard accent="fuchsia" className="lg:col-span-12 lg:order-2">
          <Title
            right={
              <span className={`flex items-center gap-1.5 text-xs ${isRunning ? "text-emerald-300" : "text-slate-400"}`}>
                <span className={`h-1.5 w-1.5 rounded-full ${isRunning ? "animate-pulse bg-emerald-400" : "bg-slate-500"}`} />
                {isRunning ? "AI is watching live traffic" : "AI is ready"}
              </span>
            }
          >
            AI Detection
          </Title>
          <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
            <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-4">
              <div className="text-sm font-semibold text-white">AI Guard</div>
              <div className="text-xs text-slate-400">Checks every connection and flags attacks</div>
              <div className={`mt-3 text-sm font-medium ${classifier.data ? "text-emerald-300" : "text-slate-500"}`}>
                {classifier.data ? "● Active and ready" : "● Loading..."}
              </div>
              <div className="mt-1 text-[11px] text-slate-500">
                {isRunning ? "Scoring live traffic now" : "Press Start Live Scan to begin"}
              </div>
            </div>

            <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-4">
              <div className="text-xs text-slate-400">Flows checked by AI</div>
              <div className="mt-1 text-3xl font-semibold text-white tabular-nums">{verdicts.length}</div>
              <div className="mt-3 flex h-2.5 w-full overflow-hidden rounded-full bg-white/10">
                <div className="bg-emerald-400" style={{ width: `${verdicts.length ? (normalCount / verdicts.length) * 100 : 0}%` }} />
                <div className="bg-rose-400" style={{ width: `${verdicts.length ? (suspiciousCount / verdicts.length) * 100 : 0}%` }} />
              </div>
              <div className="mt-2 flex justify-between text-xs">
                <span className="text-emerald-300">{normalCount} normal</span>
                <span className="text-rose-300">{suspiciousCount} suspicious</span>
              </div>
            </div>

            <div className="rounded-2xl border border-white/10 bg-black/30 p-3 text-xs">
              <div className="mb-2 text-slate-400">Latest AI verdicts</div>
              {verdicts.length === 0 && (
                <div className="p-2 text-slate-500">Waiting for traffic. Press Start Live Scan to monitor live packets.</div>
              )}
              <div className="space-y-1">
                {verdicts.slice(0, 5).map((v) => {
                  const bad = v.decision === "ANOMALOUS";
                  const t = formatLocalTime(v.timestamp);
                  return (
                    <div key={v.id} className="flex items-center justify-between gap-2 rounded-lg px-2 py-1.5 hover:bg-white/5">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className={`truncate font-medium ${bad ? "text-rose-200" : "text-slate-200"}`}>
                            {bad ? "Suspicious" : "Normal"}
                          </span>
                          {t && <span className="shrink-0 font-mono text-[10px] text-slate-400">{t}</span>}
                        </div>
                        <div className="truncate font-mono text-[11px] text-slate-500">
                          {v.source_ip} → {v.destination_ip}:{v.destination_port}
                        </div>
                      </div>
                      <span className="shrink-0 tabular-nums text-slate-400">{Math.round((v.anomaly_score || 0) * 100)}%</span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
          <p className="mt-3 text-xs text-slate-400">
            Percent = how unusual the AI thinks the traffic is. High means suspicious.
          </p>
        </GlowCard>

        <GlowCard accent="cyan" className="lg:col-span-7 lg:order-5">
          <Title right={<span className="text-xs text-slate-400">Updates every 5s</span>}>Apps using the internet now</Title>
          <div className="mb-4 flex items-baseline gap-6">
            <div>
              <span className="text-4xl font-semibold text-white tabular-nums">{apps.data?.total_apps ?? "–"}</span>
              <span className="ml-2 text-sm text-slate-400">apps</span>
            </div>
            <div>
              <span className="text-4xl font-semibold text-white tabular-nums">{apps.data?.total_connections ?? "–"}</span>
              <span className="ml-2 text-sm text-slate-400">connections</span>
            </div>
          </div>
          <div className="flex-1 space-y-1.5 rounded-xl border border-white/5 bg-black/35 p-3 text-xs">
            {apps.error && !apps.data && <div className="text-slate-400 p-2">Could not reach the backend.</div>}
            {topApps.map((a) => {
              const ipList = (a.ips && a.ips.length > 0 ? a.ips : a.sample_ip ? [a.sample_ip] : []).slice(0, 2);
              return (
                <div key={a.app_name} className="flex items-center justify-between gap-3 rounded-lg px-2.5 py-2 hover:bg-white/5">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="truncate font-medium text-slate-200">{a.app_name}</span>
                      {a.exe && <span className="truncate font-mono text-[10px] text-slate-500">{a.exe}</span>}
                    </div>
                    <div className="truncate font-mono text-[11px] text-cyan-300/80">
                      {ipList.join(", ") || (a.destinations ?? []).slice(0, 2).join(", ") || a.category}
                    </div>
                  </div>
                  <span className="shrink-0 tabular-nums text-slate-300">{a.connection_count}</span>
                </div>
              );
            })}
          </div>
          {onSelectNav && (
            <button
              type="button"
              onClick={() => onSelectNav("traffic")}
              className="mt-3 text-center text-xs font-medium text-cyan-300 hover:text-cyan-200 cursor-pointer"
            >
              See all apps →
            </button>
          )}
        </GlowCard>

        <GlowCard accent="emerald" className="lg:col-span-5 lg:order-6">
          <Title right={<span className="text-xs text-slate-400">Updates every 10s</span>}>Devices on your Wi-Fi</Title>
          <div className="mb-4 flex items-baseline gap-6">
            <div>
              <span className="text-4xl font-semibold text-white tabular-nums">{wifi.data?.total_devices ?? "–"}</span>
              <span className="ml-2 text-sm text-slate-400">devices</span>
            </div>
            <div>
              <span className={`text-4xl font-semibold tabular-nums ${unknown > 0 ? "text-amber-300" : "text-emerald-300"}`}>
                {wifi.data ? unknown : "–"}
              </span>
              <span className="ml-2 text-sm text-slate-400">unknown</span>
            </div>
          </div>
          <div className="flex-1 space-y-1.5 rounded-xl border border-white/5 bg-black/35 p-3 text-xs">
            {wifi.error && !wifi.data && <div className="text-slate-400 p-2">Could not reach the backend.</div>}
            {devices.map((d) => {
              const displayName = d.hostname || (d.is_self ? "This laptop" : d.is_gateway ? "Wi-Fi router" : d.device_type || "Device");
              const subLabel = d.is_self ? "This laptop" : d.is_gateway ? "Wi-Fi router" : d.device_type || d.vendor || "";
              return (
                <div key={d.ip} className="flex items-center justify-between gap-3 rounded-lg px-2.5 py-2 hover:bg-white/5">
                  <div className="min-w-0">
                    <div className="truncate font-medium text-slate-200">{displayName}</div>
                    <div className="truncate font-mono text-[11px] text-emerald-300/80">
                      {d.ip}{subLabel && subLabel !== displayName ? ` · ${subLabel}` : ""}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 text-[11px] ${d.trust_status === "UNKNOWN" ? "text-amber-300" : "text-emerald-300"}`}
                  >
                    {d.trust_status === "UNKNOWN" ? "Unknown" : "OK"}
                  </span>
                </div>
              );
            })}
          </div>
          {onSelectNav && (
            <button
              type="button"
              onClick={() => onSelectNav("wifi")}
              className="mt-3 text-center text-xs font-medium text-emerald-300 hover:text-emerald-200 cursor-pointer"
            >
              Scan my Wi-Fi →
            </button>
          )}
        </GlowCard>

        <GlowCard accent="amber" className="lg:col-span-8 lg:order-3">
          <Title right={<span className="text-xs text-slate-400">Last {history.length} readings, every 5s</span>}>
            Live connections graph
          </Title>
          <div className="relative h-48 w-full">
            {history.length < 2 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-400">Collecting live readings...</div>
            ) : (
              <>
                <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="absolute inset-0 h-full w-full overflow-visible">
                  <defs>
                    <linearGradient id="lo-fill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#fbbf24" stopOpacity="0.35" />
                      <stop offset="100%" stopColor="#fbbf24" stopOpacity="0" />
                    </linearGradient>
                  </defs>
                  {[25, 50, 75].map((y) => (
                    <line key={y} x1="0" x2="100" y1={y} y2={y} stroke="rgba(255,255,255,0.06)" strokeDasharray="3 4" vectorEffect="non-scaling-stroke" />
                  ))}
                  <polygon points={`0,100 ${chartPoints} 100,100`} fill="url(#lo-fill)" />
                  <polyline points={chartPoints} fill="none" stroke="#fbbf24" strokeWidth="2.5" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
                </svg>
                <span className="absolute left-0 top-0 text-[11px] text-slate-500">{maxVal}</span>
                <span className="absolute bottom-0 left-0 text-[11px] text-slate-500">{minVal}</span>
              </>
            )}
          </div>
          <p className="mt-3 text-xs text-slate-400">
            Number of open internet connections on this laptop over time. Real readings, no demo data.
          </p>
        </GlowCard>

        <GlowCard accent="indigo" className="lg:col-span-4 lg:order-4">
          <Title
            right={
              <span className={`text-xs ${isRunning ? "text-emerald-300" : "text-slate-400"}`}>
                {isRunning ? "Live scan running" : "Live scan stopped"}
              </span>
            }
          >
            Live packet scan
          </Title>
          <div className="flex flex-wrap items-baseline gap-x-8 gap-y-2">
            <div>
              <span className="text-3xl font-semibold text-white tabular-nums">
                {isRunning ? (sessionInfo?.packet_count ?? 0).toLocaleString() : "–"}
              </span>
              <span className="ml-2 text-sm text-slate-400">packets captured this scan</span>
            </div>
            <p className="text-xs text-slate-400">
              {isRunning
                ? "Capturing real packets from your network card right now."
                : "Press Start Live Scan (top right) to capture real packets."}
            </p>
          </div>
        </GlowCard>
      </div>
    </div>
  );
}
