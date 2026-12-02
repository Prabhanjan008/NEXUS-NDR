import { useEffect, useMemo, useRef, useState } from "react";
import type { CSSProperties, MouseEvent, ReactNode, TouchEvent } from "react";

type Accent = "indigo" | "cyan" | "emerald" | "fuchsia" | "amber";
type LineType = "ok" | "info" | "alert";

interface QuickTile {
  id: string;
  navTarget: string;
  name: string;
  tag: string;
  desc: string;
  rgb: string;
  icon: ReactNode;
}

export interface NexusBentoProps {
  stats?: {
    devices_count?: number;
    events_count?: number;
    total_bytes?: number;
    total_packets?: number;
    internal_flows?: number;
    external_flows?: number;
  } | null;
  detectionStatus?: {
    normal_flows_count?: number;
    anomalous_flows_count?: number;
    threshold_used?: number;
  } | null;
  alertsSummary?: {
    total_open?: number;
    total_alerts?: number;
  } | null;
  alertsList?: Array<{
    id: string;
    source_ip: string;
    destination_ip: string;
    destination_port: number;
    severity: string;
    anomaly_score: number;
    attack_label?: string;
    attack_type?: string;
    mitre_id?: string;
  }>;
  detectionResults?: Array<{
    id: string;
    source_ip: string;
    destination_ip: string;
    destination_port: number;
    anomaly_score: number;
    decision: "ANOMALOUS" | "NORMAL";
    packet_count: number;
  }>;
  sessionInfo?: {
    flow_count: number;
    normal_count: number;
    anomalous_count: number;
    packet_count: number;
    byte_count: number;
  } | null;
  classifierMetrics?: {
    accuracy?: number;
    macro_f1?: number;
  } | null;
  sessionDevicesCount?: number;
  monitorStatus?: string;
  onSimulateAttacks?: () => void;
  onSelectNav?: (nav: string) => void;
  onSelectAlert?: (alertId: string) => void;
}

const ACCENTS: Record<Accent, string> = {
  indigo: "129, 140, 248",
  cyan: "34, 211, 238",
  emerald: "52, 211, 153",
  fuchsia: "232, 121, 249",
  amber: "251, 191, 36",
};

const GRID_IMAGE =
  "linear-gradient(rgba(255,255,255,0.08) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,0.08) 1px, transparent 1px)";

function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

const clamp = (n: number, min: number, max: number) => Math.min(Math.max(n, min), max);

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

function useAnimatedNumber(target: number, duration = 600): number {
  const [value, setValue] = useState(target);
  const current = useRef(target);

  useEffect(() => {
    if (typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      current.current = target;
      setValue(target);
      return;
    }
    const from = current.current;
    const start = performance.now();
    let frame = 0;
    const tick = (now: number) => {
      const t = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - t, 3);
      current.current = from + (target - from) * eased;
      setValue(current.current);
      if (t < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target, duration]);

  return value;
}

function toSmoothPath(points: Array<{ x: number; y: number }>): string {
  return points.reduce((d, p, i) => {
    if (i === 0) return `M ${p.x} ${p.y}`;
    const prev = points[i - 1];
    const mid = (prev.x + p.x) / 2;
    return `${d} C ${mid} ${prev.y}, ${mid} ${p.y}, ${p.x} ${p.y}`;
  }, "");
}

function Icon({ children }: { children: ReactNode }) {
  return (
    <svg
      width="26"
      height="26"
      viewBox="0 0 32 32"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}

const QUICK_TILES: QuickTile[] = [
  {
    id: "traffic",
    navTarget: "traffic",
    name: "Live Apps & Scan",
    tag: "GlassWire View",
    desc: "See which apps on your laptop are using the internet right now and run deep packet AI scanning.",
    rgb: "56, 189, 248",
    icon: (
      <Icon>
        <path d="M4 16h4l3-8 5 16 4-11 2 3h6" />
      </Icon>
    ),
  },
  {
    id: "wifi",
    navTarget: "wifi",
    name: "Wi-Fi Devices",
    tag: "Intruder Check",
    desc: "Scan your home Wi-Fi to see your router, laptop, phones, and spot any unknown devices.",
    rgb: "52, 211, 153",
    icon: (
      <Icon>
        <path d="M5 12.5a15.5 15.5 0 0 1 22 0" />
        <path d="M8.5 16.5a10.5 10.5 0 0 1 15 0" />
        <path d="M12.5 20.5a5 5 0 0 1 7 0" />
        <circle cx="16" cy="25" r="1.2" fill="currentColor" />
      </Icon>
    ),
  },
  {
    id: "attack-demo",
    navTarget: "alerts:demo",
    name: "Attack Demo",
    tag: "Viva Mode",
    desc: "Launch 1-click cyberattacks (Port Scan, DDoS, SSH Hack) and watch the AI detect and block them live.",
    rgb: "251, 191, 36",
    icon: (
      <Icon>
        <circle cx="16" cy="16" r="10" />
        <circle cx="16" cy="16" r="3" />
        <path d="M16 2v5M16 25v5M2 16h5M25 16h5" />
      </Icon>
    ),
  },
  {
    id: "alerts",
    navTarget: "alerts",
    name: "Active Threats",
    tag: "Block / Trust",
    desc: "View grouped threat incidents with 1-click Block IP, Trust (Safe), and plain-English AI explanations.",
    rgb: "244, 63, 94",
    icon: (
      <Icon>
        <path d="M16 4 4 10v6c0 7 5 11.5 12 13 7-1.5 12-6 12-13v-6L16 4Z" />
        <path d="M16 11v5M16 20h.01" />
      </Icon>
    ),
  },
];

export function GlowCard({
  accent,
  className = "",
  children,
}: {
  accent: Accent;
  className?: string;
  children: ReactNode;
}) {
  const [pos, setPos] = useState({ x: 0, y: 0 });
  const [active, setActive] = useState(false);
  const rgb = ACCENTS[accent];

  const moveTo = (clientX: number, clientY: number, el: HTMLElement) => {
    const rect = el.getBoundingClientRect();
    setPos({ x: clientX - rect.left, y: clientY - rect.top });
  };

  const handleMouseMove = (e: MouseEvent<HTMLDivElement>) => moveTo(e.clientX, e.clientY, e.currentTarget);
  const handleTouch = (e: TouchEvent<HTMLDivElement>) => {
    const touch = e.touches[0];
    if (touch) {
      moveTo(touch.clientX, touch.clientY, e.currentTarget);
      setActive(true);
    }
  };

  const gridMask = `radial-gradient(220px circle at ${pos.x}px ${pos.y}px, black, transparent 75%)`;

  return (
    <div
      onMouseMove={handleMouseMove}
      onMouseEnter={() => setActive(true)}
      onMouseLeave={() => setActive(false)}
      onTouchStart={handleTouch}
      onTouchMove={handleTouch}
      onTouchEnd={() => setActive(false)}
      className={cx("relative rounded-3xl", className)}
    >
      <div aria-hidden="true" className="absolute inset-0 rounded-3xl" style={{ background: "var(--cb-rim, rgba(255,255,255,0.1))" }} />
      <div
        aria-hidden="true"
        className={cx("absolute inset-0 rounded-3xl transition-opacity duration-500", active ? "opacity-100" : "opacity-0")}
        style={{
          background: `radial-gradient(240px circle at ${pos.x}px ${pos.y}px, rgba(${rgb}, 0.65), transparent 70%)`,
        }}
      />
      <div
        aria-hidden="true"
        className="absolute inset-px overflow-hidden rounded-[23px] backdrop-blur-md"
        style={{ background: "var(--cb-glass-2, rgba(16, 24, 32, 0.72))" }}
      >
        <div
          className={cx("absolute inset-0 transition-opacity duration-500", active ? "opacity-100" : "opacity-0")}
          style={{
            background: `radial-gradient(380px circle at ${pos.x}px ${pos.y}px, rgba(${rgb}, 0.14), transparent 65%)`,
          }}
        />
        <div
          className={cx("absolute inset-0 transition-opacity duration-500", active ? "opacity-100" : "opacity-0")}
          style={{
            backgroundImage: GRID_IMAGE,
            backgroundSize: "26px 26px",
            maskImage: gridMask,
            WebkitMaskImage: gridMask,
          }}
        />
      </div>
      {/* Content */}
      <div className="relative z-10 flex h-full min-w-0 flex-col p-5 sm:p-6">{children}</div>
    </div>
  );
}

function CardTitle({ children, right }: { children: ReactNode; right?: ReactNode }) {
  return (
    <div className="mb-4 flex items-center justify-between gap-3">
      <h3 className="text-sm font-medium text-slate-300">{children}</h3>
      {right}
    </div>
  );
}

/* ==========================================================================
   Main Clean 5-Card Bento Dashboard
   ========================================================================== */

export default function TechStackBento({
  stats,
  detectionStatus,
  alertsSummary,
  alertsList = [],
  detectionResults = [],
  classifierMetrics,
  monitorStatus = "STOPPED",
  onSimulateAttacks,
  onSelectNav,
  onSelectAlert,
}: NexusBentoProps) {
  const [hoverPoint, setHoverPoint] = useState<number | null>(null);
  const [activeTileId, setActiveTileId] = useState<string | null>(null);

  const isRunning = monitorStatus === "RUNNING";
  const totalFlows = stats?.events_count ?? 0;
  const openThreats = alertsSummary?.total_open ?? 0;
  const totalThreats = detectionStatus?.anomalous_flows_count ?? alertsList.length;
  const safeFlows = Math.max(0, totalFlows - totalThreats);
  const totalBytes = stats?.total_bytes ?? 0;
  const totalDevices = stats?.devices_count ?? 0;

  const animatedFlows = useAnimatedNumber(totalFlows, 550);
  const animatedPackets = useAnimatedNumber(stats?.total_packets ?? 0, 550);

  // Smooth chart from recent anomaly scores
  const series = useMemo(() => {
    const recent = detectionResults
      .slice(0, 28)
      .reverse()
      .map((d) => clamp(Math.round((d.anomaly_score || 0) * 100), 8, 96));
    if (recent.length >= 4) return recent;
    return Array.from({ length: 20 }, (_, i) => 38 + Math.round(Math.sin(i * 0.5) * 6));
  }, [detectionResults]);

  const points = series.map((v, i) => ({
    x: (i / Math.max(series.length - 1, 1)) * 100,
    y: 94 - (v / 100) * 82,
  }));
  const line = toSmoothPath(points);
  const area = `${line} L 100 100 L 0 100 Z`;
  const shown = hoverPoint ?? series.length - 1;

  // Clean plain-English live feed lines (capped to 5 concise items so card height stays crisp)
  const feedLines = useMemo(() => {
    const out: Array<{ id: string; type: LineType; title: string; sub: string; alertId?: string }> = [];
    if (alertsList.length > 0) {
      alertsList.slice(0, 5).forEach((a) => {
        out.push({
          id: a.id,
          type: "alert",
          title: a.attack_label || "Suspicious Activity",
          sub: a.source_ip,
          alertId: a.id,
        });
      });
    } else if (detectionResults.length > 0) {
      detectionResults.slice(0, 5).forEach((d) => {
        out.push({
          id: d.id,
          type: d.decision === "ANOMALOUS" ? "alert" : "ok",
          title: d.decision === "ANOMALOUS" ? "Unusual traffic" : "Normal traffic",
          sub: `${d.source_ip} → ${d.destination_ip}`,
        });
      });
    } else {
      out.push({ id: "1", type: "ok", title: "AI engine is ready", sub: "Hybrid model loaded" });
      out.push({ id: "2", type: "info", title: "Waiting for activity", sub: "Start a live scan or run an attack demo" });
    }
    return out;
  }, [alertsList, detectionResults]);

  // 4 simple score rings
  const cleanPct = totalFlows > 0 ? Math.round((safeFlows / totalFlows) * 100) : 100;
  const accuracyPct = classifierMetrics?.accuracy ? Math.round(classifierMetrics.accuracy * 100) : 99;
  const f1Pct = classifierMetrics?.macro_f1 ? Math.round(classifierMetrics.macro_f1 * 100) : 99;
  const rings = [
    { label: "AI Acc", score: accuracyPct },
    { label: "Safe %", score: cleanPct },
    { label: "Score", score: f1Pct },
    { label: "Health", score: 100 },
  ];
  const radius = 20;
  const circumference = 2 * Math.PI * radius;

  // Packet bars
  const bars = useMemo(() => {
    const raw = detectionResults.slice(0, 14).reverse().map((d) => Math.max(1, Math.log1p(d.packet_count || 1)));
    while (raw.length < 14) raw.unshift(0.4);
    return raw;
  }, [detectionResults]);
  const maxBar = Math.max(...bars, 1);

  const activeTile = QUICK_TILES.find((t) => t.id === activeTileId);

  return (
    <>
      <style>{`
        @keyframes tb-pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }
        .tb-pulse { animation: tb-pulse 1.6s ease-in-out infinite; }
        @keyframes tb-ring { from { stroke-dashoffset: var(--from); } to { stroke-dashoffset: var(--to); } }
        .tb-ring { animation: tb-ring 1.1s cubic-bezier(0.4, 0, 0.2, 1) both; }
        @media (prefers-reduced-motion: reduce) {
          .tb-pulse, .tb-ring { animation: none; }
        }
      `}</style>

      <div className="mx-auto max-w-6xl space-y-6">
        {/* Simple Greeting + 1 Quick Action */}
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div>
            <h2 className="text-2xl sm:text-3xl font-semibold tracking-tight text-white">
              {openThreats > 0
                ? `${openThreats} threat${openThreats === 1 ? "" : "s"} need your attention`
                : "Your network looks safe"}
            </h2>
            <p className="mt-1.5 text-sm text-slate-400">
              {isRunning
                ? "Scanning live traffic right now."
                : "Start a live scan or test an attack to see the AI in action."}
            </p>
          </div>

          {onSimulateAttacks && (
            <button
              type="button"
              onClick={onSimulateAttacks}
              className="self-start sm:self-auto px-4 py-2 rounded-full text-xs font-medium bg-white/10 hover:bg-white/15 border border-white/15 text-white transition-all cursor-pointer"
            >
              Run Quick Attack Test →
            </button>
          )}
        </div>

        {/* Properly Proportioned 12-Column Bento Grid (Zero Overflow / Zero Squishing) */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Row 1 Left (7 cols): Network Activity */}
          <GlowCard accent="indigo" className="min-h-[340px] lg:col-span-7">
            <CardTitle
              right={
                <span className={cx("flex items-center gap-1.5 text-xs", isRunning ? "text-emerald-300" : "text-slate-400")}>
                  <span className={cx("h-1.5 w-1.5 rounded-full", isRunning ? "tb-pulse bg-emerald-400" : "bg-slate-500")} />
                  {isRunning ? "Scanning" : "Idle"}
                </span>
              }
            >
              Network activity
            </CardTitle>

            <div className="mb-4 flex flex-wrap items-baseline gap-2">
              <span className="text-4xl sm:text-5xl font-semibold leading-none tracking-tight text-white tabular-nums">
                {Math.round(animatedFlows).toLocaleString()}
              </span>
              <span className="text-sm text-slate-400">connections checked</span>
            </div>

            <div
              className="relative h-36 w-full flex-1 cursor-crosshair"
              onMouseMove={(e) => {
                const rect = e.currentTarget.getBoundingClientRect();
                const ratio = clamp((e.clientX - rect.left) / rect.width, 0, 1);
                setHoverPoint(Math.round(ratio * (series.length - 1)));
              }}
              onMouseLeave={() => setHoverPoint(null)}
            >
              <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="absolute inset-0 h-full w-full overflow-visible">
                <defs>
                  <linearGradient id="tb-lat-fill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#818cf8" stopOpacity="0.35" />
                    <stop offset="100%" stopColor="#818cf8" stopOpacity="0" />
                  </linearGradient>
                </defs>
                {[30, 60].map((y) => (
                  <line key={y} x1="0" x2="100" y1={y} y2={y} stroke="rgba(255,255,255,0.06)" strokeDasharray="3 4" vectorEffect="non-scaling-stroke" />
                ))}
                <path d={area} fill="url(#tb-lat-fill)" />
                <path
                  d={line}
                  fill="none"
                  stroke="#a5b4fc"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  vectorEffect="non-scaling-stroke"
                  style={{ filter: "drop-shadow(0 0 6px rgba(129,140,248,0.7))" }}
                />
              </svg>
              <span
                aria-hidden="true"
                className="pointer-events-none absolute h-3 w-3 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-indigo-200 bg-indigo-500 shadow-[0_0_12px_rgba(129,140,248,0.9)]"
                style={{ left: `${points[shown].x}%`, top: `${points[shown].y}%` }}
              />
              {hoverPoint !== null && (
                <div
                  className="pointer-events-none absolute -translate-x-1/2 -translate-y-full whitespace-nowrap rounded-lg border border-white/10 bg-[#161a2b]/95 px-2.5 py-1 text-xs text-white shadow-xl"
                  style={{
                    left: `clamp(48px, ${points[hoverPoint].x}%, calc(100% - 48px))`,
                    top: `calc(${points[hoverPoint].y}% - 12px)`,
                  }}
                >
                  Risk level: {series[hoverPoint]}%
                </div>
              )}
            </div>

            <div className="mt-4 grid grid-cols-3 gap-4 border-t border-white/10 pt-4 text-xs">
              <div>
                <div className="text-slate-400">Safe</div>
                <div className="mt-0.5 text-lg font-semibold text-emerald-300 tabular-nums">{safeFlows.toLocaleString()}</div>
              </div>
              <div>
                <div className="text-slate-400">Suspicious</div>
                <div className="mt-0.5 text-lg font-semibold text-rose-300 tabular-nums">{totalThreats.toLocaleString()}</div>
              </div>
              <div>
                <div className="text-slate-400">Devices</div>
                <div className="mt-0.5 text-lg font-semibold text-white tabular-nums">{totalDevices.toLocaleString()}</div>
              </div>
            </div>
          </GlowCard>

          {/* Row 1 Right (5 cols): Recent Threats */}
          <GlowCard accent="fuchsia" className="min-h-[340px] lg:col-span-5">
            <CardTitle
              right={
                <span className="flex items-center gap-1.5" aria-hidden="true">
                  <span className="h-2.5 w-2.5 rounded-full bg-rose-400/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-amber-400/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-emerald-400/80" />
                </span>
              }
            >
              Recent threats
            </CardTitle>

            <div className="flex flex-1 flex-col justify-between rounded-xl border border-white/5 bg-black/35 p-3 text-xs">
              <div className="space-y-1.5">
                {feedLines.map((line) => (
                  <button
                    key={line.id}
                    type="button"
                    disabled={!line.alertId}
                    onClick={() => line.alertId && onSelectAlert?.(line.alertId)}
                    className={cx(
                      "flex w-full min-w-0 items-center gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors",
                      line.alertId ? "hover:bg-white/10 cursor-pointer" : "cursor-default"
                    )}
                  >
                    <span
                      className={cx(
                        "h-2 w-2 shrink-0 rounded-full",
                        line.type === "alert" ? "bg-rose-400" : line.type === "ok" ? "bg-emerald-400" : "bg-slate-500"
                      )}
                    />
                    <div className="min-w-0 flex-1">
                      <div className={cx("truncate font-medium", line.type === "alert" ? "text-rose-200" : "text-slate-200")}>
                        {line.title}
                      </div>
                      <div className="truncate text-[11px] text-slate-500 font-mono">
                        {line.sub}
                      </div>
                    </div>
                  </button>
                ))}
              </div>
              {onSelectNav && (
                <button
                  type="button"
                  onClick={() => onSelectNav("alerts")}
                  className="mt-2 pt-2.5 text-center text-xs font-medium text-fuchsia-300 hover:text-fuchsia-200 border-t border-white/10 cursor-pointer"
                >
                  View &amp; manage all threats →
                </button>
              )}
            </div>
          </GlowCard>

          {/* Row 2 Left (6 cols): AI Health Score Rings */}
          <GlowCard accent="emerald" className="min-h-[200px] lg:col-span-6">
            <CardTitle right={<span className="text-xs text-emerald-300">Hybrid AI Active</span>}>
              AI Health
            </CardTitle>
            <div className="grid grid-cols-4 gap-3 flex-1 items-center py-2">
              {rings.map((item) => (
                <div key={item.label} className="flex flex-col items-center gap-2">
                  <div className="relative h-16 w-16">
                    <svg viewBox="0 0 50 50" className="h-full w-full -rotate-90" aria-hidden="true">
                      <circle cx="25" cy="25" r={radius} fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth="4" />
                      <circle
                        cx="25"
                        cy="25"
                        r={radius}
                        fill="none"
                        stroke="#34d399"
                        strokeWidth="4"
                        strokeLinecap="round"
                        strokeDasharray={circumference}
                        className="tb-ring"
                        style={
                          {
                            "--from": `${circumference}`,
                            "--to": `${circumference * (1 - clamp(item.score, 0, 100) / 100)}`,
                          } as CSSProperties
                        }
                      />
                    </svg>
                    <span className="absolute inset-0 flex items-center justify-center text-sm font-semibold text-white tabular-nums">
                      {item.score}%
                    </span>
                  </div>
                  <span className="text-xs text-slate-400">{item.label}</span>
                </div>
              ))}
            </div>
          </GlowCard>

          {/* Row 2 Right (6 cols): Traffic & Packet Volume */}
          <GlowCard accent="cyan" className="min-h-[200px] lg:col-span-6">
            <CardTitle right={<span className="text-xs font-mono text-cyan-300">{formatBytes(totalBytes)}</span>}>
              Packets scanned
            </CardTitle>
            <div className="flex items-baseline gap-2">
              <span className="text-3xl sm:text-4xl font-semibold leading-none tracking-tight text-white tabular-nums">
                {Math.round(animatedPackets).toLocaleString()}
              </span>
              <span className="text-xs text-slate-400">total packets</span>
            </div>
            <div className="mt-auto flex h-16 items-end gap-1.5 pt-4" aria-hidden="true">
              {bars.map((v, i) => (
                <span
                  key={i}
                  className={cx(
                    "flex-1 rounded-sm transition-all duration-700",
                    i === bars.length - 1 ? "bg-cyan-300 shadow-[0_0_10px_rgba(103,232,249,0.8)]" : "bg-cyan-400/30"
                  )}
                  style={{ height: `${Math.max((v / maxBar) * 100, 14)}%` }}
                />
              ))}
            </div>
          </GlowCard>

          {/* Row 3 Full Width (12 cols): Quick Actions */}
          <GlowCard accent="amber" className="lg:col-span-12">
            <CardTitle>Quick actions</CardTitle>
            <ul className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {QUICK_TILES.map((tile) => {
                const on = tile.id === activeTileId;
                return (
                  <li key={tile.id}>
                    <button
                      type="button"
                      onClick={() => onSelectNav?.(tile.navTarget)}
                      onMouseEnter={() => setActiveTileId(tile.id)}
                      onMouseLeave={() => setActiveTileId(null)}
                      className="flex w-full flex-col items-center gap-1.5 rounded-2xl border px-3 py-4 transition-all duration-300 cursor-pointer"
                      style={{
                        color: on ? `rgb(${tile.rgb})` : "#94a3b8",
                        borderColor: on ? `rgba(${tile.rgb}, 0.55)` : "rgba(255,255,255,0.08)",
                        background: on ? `rgba(${tile.rgb}, 0.1)` : "rgba(255,255,255,0.03)",
                        transform: on ? "translateY(-3px)" : "translateY(0)",
                      }}
                    >
                      {tile.icon}
                      <span className={cx("text-sm font-medium", on ? "text-white" : "text-slate-200")}>{tile.name}</span>
                      <span className="text-[11px] text-slate-500">{tile.tag}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
            <p className="mt-4 min-h-[20px] text-xs text-slate-400">
              {activeTile ? activeTile.desc : "Click any card above to view live apps, scan Wi-Fi devices, launch an attack demo, or manage threats."}
            </p>
          </GlowCard>
        </div>
      </div>
    </>
  );
}
