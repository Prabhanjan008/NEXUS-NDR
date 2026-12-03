"use client";

import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";
import {
  AnimatePresence,
  MotionConfig,
  animate,
  motion,
  useMotionValue,
  useMotionValueEvent,
  useReducedMotion,
  useTransform,
} from "motion/react";
import {
  ArrowRight,
  Bell,
  Info,
  LayoutGrid,
  Play,
  Radio,
  Shield,
  ShieldAlert,
  Square,
  UserCheck,
  Wifi,
} from "lucide-react";

export type CorbelPalette = "mono" | "pastel" | "ocean" | "sage";
export type CorbelTheme = "light" | "dark";

export interface CorbelNexusProps {
  activeNav: "dashboard" | "traffic" | "wifi" | "alerts" | "about";
  onSelectNav: (nav: string) => void;
  userName?: string;
  profileLabel?: string;
  onSwitchProfile?: () => void;
  monitorStatus?: "RUNNING" | "STOPPED";
  monitorLoading?: boolean;
  onToggleMonitor?: () => void;
  sessionInfo?: { packet_count?: number; flow_count?: number } | null;
  detectionResults?: Array<{
    id: string;
    timestamp?: string | null;
    source_ip: string;
    source_name?: string;
    destination_ip: string;
    destination_name?: string;
    destination_port: number;
    service_name?: string;
    anomaly_score: number;
    decision: string;
    attack_label?: string;
  }>;
  alertsList?: Array<{
    id: string;
    source_ip: string;
    destination_ip: string;
    destination_port: number;
    severity: string;
    anomaly_score: number;
    attack_label?: string;
  }>;
  alertsCount?: number;
  unknownWifiCount?: number;
  onSelectAlert?: (id: string) => void;
  children?: ReactNode;
}

const EXPO: [number, number, number, number] = [0.16, 1, 0.3, 1];
const IN_OUT: [number, number, number, number] = [0.65, 0, 0.35, 1];
const BACK: [number, number, number, number] = [0.22, 1, 0.36, 1];

const initialsOf = (name: string) =>
  name
    .replace(/&/g, "")
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => w.charAt(0).toUpperCase())
    .join("") || "PR";

function formatLocalTime(ts?: string | null): string {
  if (!ts) return "";
  const normalized = ts.endsWith("Z") || /[+-]\d\d:\d\d$/.test(ts) ? ts : `${ts}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

const STYLE = `
.cb{
  --cb-bg:#e6ecef;--cb-mesh-a:#bcd9f2;--cb-mesh-b:#bfe6d6;--cb-mesh-c:#f6cfc7;
  --cb-glass:rgba(255,255,255,.55);--cb-glass-2:rgba(255,255,255,.72);--cb-glass-3:rgba(255,255,255,.9);--cb-rim:rgba(255,255,255,.85);
  --cb-float:#fbfcfd;--cb-surface:#fbfcfd;--cb-surface-2:rgba(255,255,255,.55);
  --cb-well:rgba(20,32,42,.06);--cb-line:rgba(20,32,42,.09);--cb-line-2:rgba(20,32,42,.16);
  --cb-shadow:0 1px 0 rgba(255,255,255,.7) inset,0 24px 48px -30px rgba(28,60,82,.3);
  --cb-shadow-pop:0 24px 60px -18px rgba(20,40,56,.34),0 2px 6px rgba(20,40,56,.08);
  --cb-text:#14202a;--cb-muted:#4c5a65;--cb-faint:#5f6d78;
  --cb-primary:#2a6f9a;--cb-primary-2:#8ec3ea;--cb-primary-ink:#1d5578;--cb-primary-soft:#d6e8f5;
  --cb-pill:#14202a;--cb-on-pill:#f3f7f8;--cb-dock:#14202a;--cb-on-dock:#f3f7f8;
  --cb-sky:#a9d2f1;--cb-mint:#a7e1ca;--cb-coral:#f6b4a3;--cb-lemon:#f1e08f;
  --cb-ocean:#1f4d6a;--cb-oc-1:#a9d2f1;--cb-oc-2:#a7e1ca;--cb-oc-3:#f1e08f;
  --cb-c1:#2a6f9a;--cb-c2:#8ec3ea;--cb-c3:#2f9a7e;--cb-c4:#df7659;--cb-c5:#cf9426;
  --cb-up:#22735c;--cb-up-soft:#d5eee4;--cb-down:#b1412a;--cb-down-soft:#f8e1da;
  color-scheme:light;color:var(--cb-text);background:var(--cb-bg);
  font-family:'Urbanist','Avenir Next','Segoe UI Variable Display','Segoe UI',ui-sans-serif,system-ui,sans-serif;
  font-size:15px;font-weight:500;line-height:1.5;font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased;
}
.cb[data-theme="dark"]{
  --cb-bg:#0c1216;--cb-mesh-a:rgba(70,140,200,.32);--cb-mesh-b:rgba(46,160,128,.24);--cb-mesh-c:rgba(230,120,95,.15);
  --cb-glass:rgba(255,255,255,.05);--cb-glass-2:rgba(255,255,255,.085);--cb-glass-3:#1d272e;--cb-rim:rgba(255,255,255,.085);
  --cb-float:#1a242b;--cb-surface:#172129;--cb-surface-2:rgba(255,255,255,.06);
  --cb-well:rgba(255,255,255,.065);--cb-line:rgba(255,255,255,.085);--cb-line-2:rgba(255,255,255,.16);
  --cb-shadow:0 1px 0 rgba(255,255,255,.05) inset,0 24px 48px -30px rgba(0,0,0,.7);
  --cb-shadow-pop:0 24px 60px -18px rgba(0,0,0,.7),0 0 0 1px rgba(255,255,255,.08);
  --cb-text:#e8eef1;--cb-muted:#a7b3bb;--cb-faint:#8d9aa3;
  --cb-primary:#79b6e3;--cb-primary-2:#a9d2f1;--cb-primary-ink:#a9d2f1;--cb-primary-soft:rgba(121,182,227,.15);
  --cb-pill:#e8eef1;--cb-on-pill:#0f171c;--cb-dock:rgba(255,255,255,.08);--cb-on-dock:#e8eef1;--cb-ocean:#1e4c70;
  --cb-c1:#79b6e3;--cb-c2:#b8daf3;--cb-c3:#5fcaa8;--cb-c4:#f09a82;--cb-c5:#e7b552;
  --cb-up:#6fd3b0;--cb-up-soft:rgba(111,211,176,.13);--cb-down:#f2937c;--cb-down-soft:rgba(242,147,124,.13);
  color-scheme:dark;
}
.cb[data-palette="mono"]{
  --cb-bg:#efefed;--cb-mesh-a:#e1e1de;--cb-mesh-b:#f9f9f7;--cb-mesh-c:#e6e6e3;
  --cb-glass:rgba(255,255,255,.64);--cb-glass-2:rgba(255,255,255,.78);--cb-glass-3:rgba(255,255,255,.94);--cb-rim:rgba(255,255,255,.92);
  --cb-float:#fcfcfb;--cb-surface:#fcfcfb;--cb-text:#121212;--cb-muted:#4f4f4c;--cb-faint:#636360;
  --cb-primary:#121212;--cb-primary-2:#a3a39e;--cb-primary-ink:#121212;--cb-primary-soft:#e4e4e1;
  --cb-pill:#121212;--cb-on-pill:#f6f6f4;--cb-dock:#121212;--cb-on-dock:#f6f6f4;
  --cb-sky:#121212;--cb-mint:#ffffff;--cb-lemon:#e2e2de;--cb-coral:#d2d2cd;--cb-ocean:#121212;
}
.cb[data-palette="mono"][data-theme="dark"]{
  --cb-bg:#0b0b0b;--cb-mesh-a:rgba(255,255,255,.05);--cb-mesh-b:rgba(255,255,255,.025);--cb-mesh-c:rgba(255,255,255,.035);
  --cb-glass:rgba(255,255,255,.045);--cb-glass-2:rgba(255,255,255,.08);--cb-glass-3:#202020;--cb-rim:rgba(255,255,255,.075);
  --cb-float:#1a1a1a;--cb-surface:#161616;--cb-text:#ededeb;--cb-muted:#a9a9a5;--cb-faint:#8e8e8a;
  --cb-primary:#ededeb;--cb-primary-2:#6c6c68;--cb-primary-ink:#ffffff;--cb-pill:#ededeb;--cb-on-pill:#111111;
  --cb-sky:#f0f0ee;--cb-mint:#d6d6d2;--cb-lemon:#c2c2bd;--cb-coral:#ababa6;--cb-ocean:#222222;
}
.cb[data-palette="ocean"]{
  --cb-bg:#e4ebf0;--cb-mesh-a:#b4d3ef;--cb-mesh-b:#b6e2e6;--cb-mesh-c:#cfe0f3;
  --cb-sky:#9fcbef;--cb-mint:#9fdce0;--cb-lemon:#cfe3f5;--cb-coral:#8fc6d6;--cb-ocean:#173f5f;
}
.cb[data-palette="ocean"][data-theme="dark"]{
  --cb-bg:#0a1118;--cb-mesh-a:rgba(60,130,200,.34);--cb-mesh-b:rgba(40,160,170,.24);--cb-mesh-c:rgba(90,140,210,.16);--cb-ocean:#1e4c70;
}
.cb[data-palette="sage"]{
  --cb-bg:#e9ebe4;--cb-mesh-a:#cfe3c8;--cb-mesh-b:#e6e2c6;--cb-mesh-c:#c9e2d6;
  --cb-primary:#2f6b4f;--cb-primary-2:#9ccdb2;--cb-primary-ink:#245640;
  --cb-sky:#bfe0c4;--cb-mint:#a9dcc6;--cb-lemon:#ece2a8;--cb-coral:#e9c9a7;--cb-ocean:#234a3a;
}
.cb[data-palette="sage"][data-theme="dark"]{
  --cb-bg:#0c120f;--cb-mesh-a:rgba(80,160,110,.28);--cb-mesh-b:rgba(200,180,90,.14);--cb-mesh-c:rgba(60,150,130,.2);
  --cb-primary:#8fd1ad;--cb-primary-2:#b9e3c8;--cb-primary-ink:#b9e3c8;--cb-ocean:#2a5845;
}
.cb-muted{color:var(--cb-muted)}.cb-faint{color:var(--cb-faint)}
.cb-pane{position:relative;min-width:0;border-radius:22px;background:var(--cb-glass);box-shadow:inset 0 0 0 1px var(--cb-rim),var(--cb-shadow)}
.cb-float{background:var(--cb-float);box-shadow:var(--cb-shadow-pop),inset 0 0 0 1px var(--cb-line)}
.cb-well{background:var(--cb-well)}
.cb-btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;height:38px;padding:0 16px;border-radius:999px;background:var(--cb-glass-2);box-shadow:inset 0 0 0 1px var(--cb-line-2);font-weight:600;font-size:13px;white-space:nowrap;transition:background-color .2s,color .2s;cursor:pointer}
.cb-btn:hover{background:var(--cb-glass-3)}
.cb-btn-ink{background:var(--cb-pill);color:var(--cb-on-pill);box-shadow:none}
.cb-btn-ink:hover{opacity:.9}
.cb-tile{
  --cb-text:#14202a;--cb-muted:rgba(20,32,42,.76);--cb-faint:rgba(20,32,42,.7);
  --cb-well:rgba(20,32,42,.08);--cb-line:rgba(20,32,42,.12);--cb-line-2:rgba(20,32,42,.2);
  color:var(--cb-text);border-radius:22px;
}
.cb-sky{background:var(--cb-sky)}.cb-mint{background:var(--cb-mint)}.cb-lemon{background:var(--cb-lemon)}.cb-coral{background:var(--cb-coral)}
.cb-ocean,.cb[data-palette="mono"]:not([data-theme="dark"]) .cb-sky{
  --cb-text:#f3f7f8;--cb-muted:rgba(243,247,248,.78);--cb-faint:rgba(243,247,248,.7);
  --cb-well:rgba(255,255,255,.12);--cb-line:rgba(255,255,255,.14);--cb-line-2:rgba(255,255,255,.24);
  --cb-primary:#f3f7f8;--cb-primary-ink:#f3f7f8;color:var(--cb-text);
}
.cb-ocean{background:var(--cb-ocean);border-radius:22px}
.cb-mesh{background:radial-gradient(55vmax circle at 12% 10%,var(--cb-mesh-a),transparent 60%),radial-gradient(60vmax circle at 88% 88%,var(--cb-mesh-b),transparent 60%),radial-gradient(40vmax circle at 82% 14%,var(--cb-mesh-c),transparent 60%)}
.cb-mesh i{display:none}
.cb-ping::after{content:'';position:absolute;inset:-4px;border-radius:50%;border:1.5px solid currentColor;opacity:0;animation:cb-ping 2.2s cubic-bezier(.2,.6,.3,1) infinite}
@keyframes cb-ping{0%{transform:scale(.4);opacity:.9}80%,100%{transform:scale(1.5);opacity:0}}
.cb-dock-btn{position:relative;display:grid;place-items:center;width:54px;height:54px;border-radius:50%;opacity:.82;transition:opacity .2s,background-color .2s;cursor:pointer}
.cb-dock-btn:hover,.cb-dock-btn[aria-current="page"]{opacity:1;background:rgba(255,255,255,.16)}
.cb-dock-btn[aria-current="page"]::after{content:'';position:absolute;right:4px;top:50%;width:6px;height:6px;margin-top:-3px;border-radius:50%;background:var(--cb-mint)}
.cb-tipr{position:absolute;left:calc(100% + 14px);top:50%;translate:0 -50%;padding:8px 13px;border-radius:12px;background:var(--cb-float);color:var(--cb-text);box-shadow:var(--cb-shadow-pop);font-size:14px;font-weight:600;white-space:nowrap;pointer-events:none;opacity:0;transition:opacity .18s}
.cb-dock-btn:hover .cb-tipr{opacity:1}
@media (max-width:1023.98px){
  .cb-dock-btn[aria-current="page"]::after{right:auto;left:50%;top:auto;bottom:3px;margin:0 0 0 -2.5px}
  .cb-tipr{display:none}
}
.cb-scroll{scrollbar-width:thin;scrollbar-color:var(--cb-line-2) transparent}
/* Unify inner section cards with Corbel glass & light/dark theme */
.cb .bg-\[\#0b0d15\]{background:var(--cb-glass-2) !important;border-color:var(--cb-line-2) !important;backdrop-filter:blur(12px)}
.cb .bg-black\/35,.cb .bg-black\/40,.cb .bg-black\/50,.cb .bg-black\/30{background:var(--cb-well) !important}
.cb[data-theme="light"] .text-white,.cb[data-theme="light"] .text-slate-100,.cb[data-theme="light"] .text-slate-200{color:var(--cb-text) !important}
.cb[data-theme="light"] .text-slate-300,.cb[data-theme="light"] .text-slate-400{color:var(--cb-muted) !important}
.cb[data-theme="light"] .text-slate-500{color:var(--cb-faint) !important}
.cb[data-theme="light"] .border-white\/10,.cb[data-theme="light"] .border-white\/15,.cb[data-theme="light"] .border-white\/5{border-color:var(--cb-line-2) !important}
::view-transition-old(root),::view-transition-new(root){animation:none;mix-blend-mode:normal}
`;

const PALETTE_OPTS: { id: CorbelPalette; label: string; sw: string[] }[] = [
  { id: "ocean", label: "Ocean", sw: ["#173f5f", "#9fcbef", "#9fdce0", "#8fc6d6"] },
  { id: "pastel", label: "Pastel", sw: ["#a9d2f1", "#a7e1ca", "#f1e08f", "#f6b4a3"] },
  { id: "sage", label: "Sage", sw: ["#234a3a", "#bfe0c4", "#ece2a8", "#e9c9a7"] },
  { id: "mono", label: "Mono", sw: ["#121212", "#ffffff", "#e2e2de", "#a6a6a1"] },
];

const NAV_TABS: Array<{ id: "dashboard" | "traffic" | "wifi" | "alerts" | "about"; label: string }> = [
  { id: "dashboard", label: "Overview" },
  { id: "traffic", label: "Live Apps & Scan" },
  { id: "wifi", label: "Wi-Fi Devices" },
  { id: "alerts", label: "Alerts" },
  { id: "about", label: "About" },
];

const PAGE_TITLES: Record<string, string> = {
  dashboard: "Overview",
  traffic: "Live Apps & Scan",
  wifi: "Wi-Fi Devices",
  alerts: "Alerts",
  about: "About NEXUS-NDR",
};

function Count({ value, className }: { value: number; className?: string }) {
  const reduce = useReducedMotion();
  const mv = useMotionValue(0);
  const text = useTransform(mv, (v) => Math.round(v).toLocaleString("en-US"));
  useEffect(() => {
    if (reduce) {
      mv.set(value);
      return;
    }
    const c = animate(mv, value, { duration: 0.9, ease: [0.33, 1, 0.68, 1] });
    return () => c.stop();
  }, [value, reduce, mv]);
  return <motion.span className={className}>{text}</motion.span>;
}

function RiseTitle({ text }: { text: string }) {
  return (
    <motion.h1
      key={text}
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, ease: EXPO }}
      className="whitespace-nowrap text-[28px] font-bold leading-tight tracking-[-0.025em] lg:text-[32px]"
    >
      {text}
    </motion.h1>
  );
}

function Odometer({ value }: { value: number }) {
  const s = Math.round(value).toLocaleString("en-US");
  return (
    <span className="inline-flex h-[1.3em] overflow-hidden leading-[1.3]" aria-hidden="true">
      {[...s].map((ch, i) =>
        /\d/.test(ch) ? (
          <span key={s.length - i} className="inline-block h-[1.3em] w-[.6em] overflow-hidden text-center">
            <motion.span
              className="flex flex-col"
              initial={false}
              animate={{ y: `${-Number(ch) * 1.3}em` }}
              transition={{ duration: 0.7, ease: EXPO }}
            >
              {"0123456789".split("").map((d) => (
                <span key={d} className="h-[1.3em]">
                  {d}
                </span>
              ))}
            </motion.span>
          </span>
        ) : (
          <span key={`s${s.length - i}`}>{ch}</span>
        )
      )}
    </span>
  );
}

const TICKS = 31;
const GAUGE_ARC = "M30 125 A90 90 0 0 1 210 125";
const TICK_LINES = Array.from({ length: TICKS }, (_, i) => {
  const a = Math.PI - (i / (TICKS - 1)) * Math.PI;
  const r1 = 104,
    r2 = i % 5 === 0 ? 113 : 109;
  return {
    x1: 120 + r1 * Math.cos(a),
    y1: 125 - r1 * Math.sin(a),
    x2: 120 + r2 * Math.cos(a),
    y2: 125 - r2 * Math.sin(a),
  };
});

function SecurityGauge({ score }: { score: number }) {
  const id = useId().replace(/:/g, "");
  const reduce = useReducedMotion();
  const v = useMotionValue(0);
  useEffect(() => {
    if (reduce) {
      v.set(score);
      return;
    }
    const c = animate(v, score, { duration: 1.3, ease: IN_OUT });
    return () => c.stop();
  }, [score, reduce, v]);
  const len = useTransform(v, (x) => x / 100);
  const kx = useTransform(v, (x) => 120 + 90 * Math.cos(Math.PI - (x / 100) * Math.PI));
  const ky = useTransform(v, (x) => 125 - 90 * Math.sin(Math.PI - (x / 100) * Math.PI));
  const txt = useTransform(v, (x) => String(Math.round(x)));
  const [lit, setLit] = useState(-1);
  useMotionValueEvent(v, "change", (x) => {
    const n = x > 0.5 ? Math.round((x / 100) * (TICKS - 1)) : -1;
    setLit((p) => (p === n ? p : n));
  });
  return (
    <div className="relative mx-auto mt-1 w-full max-w-[270px]">
      <svg viewBox="0 0 240 136" className="block h-auto w-full overflow-visible" role="img" aria-label={`Network safety score ${score} of 100`}>
        <defs>
          <linearGradient id={`${id}g`} x1="0" x2="1" y1="0" y2="0">
            <stop offset="0" style={{ stopColor: "var(--cb-c2)" }} />
            <stop offset=".55" style={{ stopColor: "var(--cb-c1)" }} />
            <stop offset="1" style={{ stopColor: "var(--cb-c3)" }} />
          </linearGradient>
        </defs>
        <g>
          {TICK_LINES.map((t, i) => (
            <line
              key={i}
              x1={t.x1}
              y1={t.y1}
              x2={t.x2}
              y2={t.y2}
              stroke="var(--cb-primary)"
              strokeWidth={2}
              strokeLinecap="round"
              style={{ opacity: i <= lit ? 0.85 : 0.14, transition: "opacity .25s" }}
            />
          ))}
        </g>
        <path d={GAUGE_ARC} fill="none" stroke="var(--cb-well)" strokeWidth={16} strokeLinecap="round" />
        <motion.path d={GAUGE_ARC} fill="none" stroke={`url(#${id}g)`} strokeWidth={16} strokeLinecap="round" style={{ pathLength: len }} />
        <motion.circle r={10} cx={kx} cy={ky} fill="var(--cb-ocean)" stroke="var(--cb-primary)" strokeWidth={3} />
        <motion.circle r={4} cx={kx} cy={ky} fill="var(--cb-primary)" />
      </svg>
      <div className="absolute inset-x-0 bottom-0 grid justify-items-center gap-0.5">
        <motion.b className="text-[34px] font-semibold leading-none tracking-[-0.035em]">{txt}</motion.b>
        <small className="cb-faint text-xs">of 100 safety score</small>
      </div>
    </div>
  );
}

function PillTabs({
  value,
  onSelect,
  alertsCount,
  unknownWifiCount,
}: {
  value: string;
  onSelect: (v: string) => void;
  alertsCount: number;
  unknownWifiCount: number;
}) {
  const track = useRef<HTMLDivElement>(null);
  const l = useMotionValue(0);
  const r = useMotionValue(0);
  const t = useMotionValue(0);
  const b = useMotionValue(0);
  const op = useMotionValue(0);
  const clip = useTransform([l, r, t, b], ([a, c, d, e]) => `inset(${d}px ${c}px ${e}px ${a}px round 999px)`);
  const prev = useRef<[number, number] | null>(null);
  const reduce = useReducedMotion();

  const place = useCallback(
    (animated: boolean) => {
      const box = track.current;
      if (!box) return;
      const el = box.querySelector<HTMLElement>(`[data-tab="${value}"]`);
      if (!el || !el.offsetWidth) {
        animate(op, 0, { duration: 0.2 });
        return;
      }
      const W = box.scrollWidth,
        H = box.offsetHeight;
      const L0 = el.offsetLeft,
        R0 = W - (el.offsetLeft + el.offsetWidth);
      t.set(el.offsetTop);
      b.set(H - (el.offsetTop + el.offsetHeight));
      const p = prev.current;
      prev.current = [L0, R0];
      if (!animated || reduce || !p) {
        l.set(L0);
        r.set(R0);
        animate(op, 1, { duration: 0.2 });
        return;
      }
      animate(op, 1, { duration: 0.2 });
      const right = L0 > p[0];
      animate(l, L0, { duration: right ? 0.5 : 0.32, ease: right ? IN_OUT : BACK });
      animate(r, R0, { duration: right ? 0.32 : 0.5, ease: right ? BACK : IN_OUT });
    },
    [value, reduce, l, r, t, b, op]
  );

  useLayoutEffect(() => {
    place(true);
  }, [place]);

  useEffect(() => {
    const box = track.current;
    if (!box) return;
    const ro = new ResizeObserver(() => place(false));
    ro.observe(box);
    return () => ro.disconnect();
  }, [place]);

  const countFor = (id: string) => (id === "alerts" ? alertsCount : id === "wifi" ? unknownWifiCount : 0);

  const renderRow = (copy: boolean) =>
    NAV_TABS.map((it) => {
      const count = countFor(it.id);
      const on = it.id === value;
      const inner = (
        <>
          {it.label}
          {count > 0 && (
            <span
              className={`min-w-5 rounded-full px-1.5 text-center text-[11px] font-bold leading-4 ${
                copy ? "bg-white/20 [.cb[data-theme=dark]_&]:bg-black/20" : "cb-well"
              }`}
            >
              {count}
            </span>
          )}
        </>
      );
      const cls = "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-4 py-2 text-[13px] font-semibold";
      return copy ? (
        <span key={it.id} className={cls}>
          {inner}
        </span>
      ) : (
        <button
          key={it.id}
          type="button"
          data-tab={it.id}
          aria-current={on ? "page" : undefined}
          onClick={() => onSelect(it.id)}
          className={`${cls} relative z-[1] cursor-pointer transition-colors ${on ? "" : "hover:bg-[var(--cb-well)]"}`}
        >
          {inner}
        </button>
      );
    });

  return (
    <nav aria-label="Primary" className="min-w-0 max-w-full overflow-x-auto rounded-full bg-[var(--cb-glass)] shadow-[inset_0_0_0_1px_var(--cb-rim)]">
      <div ref={track} className="relative flex w-max gap-0.5 p-1">
        {renderRow(false)}
        <motion.span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 z-[2] flex gap-0.5 bg-[var(--cb-pill)] p-1 text-[var(--cb-on-pill)]"
          style={{ clipPath: clip, opacity: op }}
        >
          {renderRow(true)}
        </motion.span>
      </div>
    </nav>
  );
}

/* =========================================================================
   Corbel-Styled Real-Time Overview (100% Real NEXUS-NDR Data)
   ========================================================================= */
function CorbelOverview({
  monitorStatus,
  sessionInfo,
  detectionResults = [],
  alertsCount = 0,
  onSelectNav,
  liveApps,
  liveWifi,
  history,
}: {
  monitorStatus: "RUNNING" | "STOPPED";
  sessionInfo?: { packet_count?: number; flow_count?: number } | null;
  detectionResults?: CorbelNexusProps["detectionResults"];
  alertsCount: number;
  onSelectNav: (nav: string) => void;
  liveApps: any;
  liveWifi: any;
  history: number[];
}) {
  const isRunning = monitorStatus === "RUNNING";
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const verdicts = (detectionResults || []).slice(0, 40);
  const suspiciousCount = verdicts.filter((v) => v.decision === "ANOMALOUS").length;
  const normalCount = verdicts.length - suspiciousCount;
  const baseScore = verdicts.length > 0 ? Math.round((normalCount / verdicts.length) * 100) : 100;
  const safetyScore = alertsCount > 0 ? Math.max(15, Math.min(baseScore, 100 - Math.min(alertsCount * 8, 55))) : Math.max(15, baseScore);

  const maxVal = Math.max(...history, 1);
  const minVal = Math.min(...history, 0);
  const span = Math.max(maxVal - minVal, 1);
  const coords = history.map((v, i) => ({
    x: (i / Math.max(history.length - 1, 1)) * 100,
    y: 92 - ((v - minVal) / span) * 80,
    v,
  }));
  const chartPoints = coords.map((p) => `${p.x},${p.y}`).join(" ");
  const activePt = coords.length > 0 ? coords[hoverIdx ?? coords.length - 1] : null;

  const topApps = (liveApps?.apps ?? []).slice(0, 6);
  const devices = (liveWifi?.devices ?? []).slice(0, 6);

  return (
    <div className="grid grid-cols-12 gap-5">
      {/* 4 Corbel Solid KPI Tiles — Standardized Padding, Alignment & Scale */}
      <section aria-label="Live summary" className="col-span-12 grid grid-cols-1 gap-5 sm:grid-cols-2 xl:grid-cols-4">
        <motion.article
          onClick={() => onSelectNav("traffic")}
          className="cb-tile cb-sky cursor-pointer flex min-h-[144px] flex-col justify-between p-6"
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, ease: EXPO }}
          whileHover={{ y: -2 }}
        >
          <span className="cb-muted text-sm font-semibold">Apps online</span>
          <p className="my-2 text-4xl font-bold leading-none tracking-[-0.03em] tabular-nums">
            <Count value={liveApps?.total_apps ?? 0} />
          </p>
          <span className="cb-faint border-t border-dashed border-[var(--cb-line-2)] pt-2.5 text-xs font-semibold">
            See live apps →
          </span>
        </motion.article>

        <motion.article
          onClick={() => onSelectNav("traffic")}
          className="cb-tile cb-mint cursor-pointer flex min-h-[144px] flex-col justify-between p-6"
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, ease: EXPO, delay: 0.05 }}
          whileHover={{ y: -2 }}
        >
          <span className="cb-muted text-sm font-semibold">Open connections</span>
          <p className="my-2 text-4xl font-bold leading-none tracking-[-0.03em] tabular-nums">
            <Count value={liveApps?.total_connections ?? 0} />
          </p>
          <span className="cb-faint border-t border-dashed border-[var(--cb-line-2)] pt-2.5 text-xs font-semibold">
            {isRunning ? `${(sessionInfo?.packet_count ?? 0).toLocaleString()} packets captured` : "Live TCP sockets"}
          </span>
        </motion.article>

        <motion.article
          onClick={() => onSelectNav("wifi")}
          className="cb-tile cb-lemon cursor-pointer flex min-h-[144px] flex-col justify-between p-6"
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, ease: EXPO, delay: 0.1 }}
          whileHover={{ y: -2 }}
        >
          <span className="cb-muted text-sm font-semibold">Wi-Fi devices</span>
          <p className="my-2 text-4xl font-bold leading-none tracking-[-0.03em] tabular-nums">
            <Count value={liveWifi?.total_devices ?? 0} />
          </p>
          <span className="cb-faint border-t border-dashed border-[var(--cb-line-2)] pt-2.5 text-xs font-semibold truncate">
            {liveWifi?.local_ip ? `Your IP: ${liveWifi.local_ip}` : `${liveWifi?.unknown_count ?? 0} unknown · Scan Wi-Fi →`}
          </span>
        </motion.article>

        <motion.article
          onClick={() => onSelectNav("alerts")}
          className="cb-tile cb-coral cursor-pointer flex min-h-[144px] flex-col justify-between p-6"
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, ease: EXPO, delay: 0.15 }}
          whileHover={{ y: -2 }}
        >
          <span className="cb-muted text-sm font-semibold">Open alerts</span>
          <p className="my-2 text-4xl font-bold leading-none tracking-[-0.03em] tabular-nums">
            <Count value={alertsCount} />
          </p>
          <span className="cb-faint border-t border-dashed border-[var(--cb-line-2)] pt-2.5 text-xs font-semibold">
            Review &amp; block →
          </span>
        </motion.article>
      </section>

      {/* Row 2 Left: Corbel Ocean AI Safety Gauge */}
      <motion.section
        className="cb-ocean col-span-12 flex flex-col justify-between p-6 lg:col-span-4"
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.55, ease: EXPO, delay: 0.08 }}
      >
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-base font-semibold tracking-tight">AI Guard Status</h2>
          <span className="text-xs font-semibold opacity-85">{isRunning ? "● Watching live" : "● Ready"}</span>
        </div>

        <div className="my-4">
          <SecurityGauge score={safetyScore} />
        </div>

        <div className="space-y-1.5 border-t border-white/15 pt-4">
          <div className="text-sm font-semibold">
            {alertsCount > 0
              ? `Action needed — ${alertsCount} open alert${alertsCount === 1 ? "" : "s"}`
              : verdicts.length > 0
              ? `All clear — ${normalCount}/${verdicts.length} recent flows normal`
              : "Your network looks safe"}
          </div>
          <p className="cb-muted text-xs leading-relaxed">
            {alertsCount > 0
              ? `${suspiciousCount} suspicious flow${suspiciousCount === 1 ? "" : "s"} flagged in recent scan.`
              : isRunning
              ? "AI is actively scoring live packets from your network card."
              : "Press Start Live Scan to monitor live traffic with AI."}
          </p>
          <button
            type="button"
            onClick={() => onSelectNav("alerts")}
            className="pt-1 inline-flex items-center gap-1.5 text-xs font-semibold underline decoration-white/40 underline-offset-4 hover:decoration-white cursor-pointer"
          >
            Open Alerts <ArrowRight size={14} />
          </button>
        </div>
      </motion.section>

      {/* Row 2 Right: Live Connections Graph */}
      <motion.section
        className="cb-pane col-span-12 flex flex-col justify-between p-6 lg:col-span-8"
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.55, ease: EXPO, delay: 0.14 }}
      >
        <div className="mb-4 flex items-center justify-between gap-3">
          <h2 className="text-base font-semibold tracking-tight">Live connections graph</h2>
          <span className="cb-faint text-xs font-mono">
            {activePt ? `${activePt.v} open · ` : ""}Last {history.length} readings (5s)
          </span>
        </div>
        <div
          className="relative h-56 w-full flex-1 cursor-crosshair"
          onMouseMove={(e) => {
            if (coords.length < 2) return;
            const rect = e.currentTarget.getBoundingClientRect();
            const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
            setHoverIdx(Math.round(ratio * (coords.length - 1)));
          }}
          onMouseLeave={() => setHoverIdx(null)}
        >
          {history.length < 2 ? (
            <div className="cb-faint flex h-full items-center justify-center text-xs">Collecting live readings...</div>
          ) : (
            <>
              <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="absolute inset-0 h-full w-full overflow-visible">
                <defs>
                  <linearGradient id="cb-live-fill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" style={{ stopColor: "var(--cb-primary)", stopOpacity: 0.35 }} />
                    <stop offset="100%" style={{ stopColor: "var(--cb-primary)", stopOpacity: 0 }} />
                  </linearGradient>
                </defs>
                {[25, 50, 75].map((y) => (
                  <line
                    key={y}
                    x1="0"
                    x2="100"
                    y1={y}
                    y2={y}
                    stroke="var(--cb-line-2)"
                    strokeDasharray="3 4"
                    vectorEffect="non-scaling-stroke"
                  />
                ))}
                <polygon points={`0,100 ${chartPoints} 100,100`} fill="url(#cb-live-fill)" />
                <polyline
                  points={chartPoints}
                  fill="none"
                  stroke="var(--cb-primary)"
                  strokeWidth="2.5"
                  strokeLinejoin="round"
                  vectorEffect="non-scaling-stroke"
                />
              </svg>
              {activePt && (
                <span
                  aria-hidden="true"
                  className="pointer-events-none absolute h-3 w-3 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-white bg-[var(--cb-primary)] shadow-[0_0_12px_var(--cb-primary)]"
                  style={{ left: `${activePt.x}%`, top: `${activePt.y}%` }}
                />
              )}
              {hoverIdx !== null && activePt && (
                <div
                  className="pointer-events-none absolute -translate-x-1/2 -translate-y-full whitespace-nowrap rounded-lg bg-[var(--cb-pill)] px-2.5 py-1 text-xs font-semibold text-[var(--cb-on-pill)] shadow-lg"
                  style={{
                    left: `clamp(52px, ${activePt.x}%, calc(100% - 52px))`,
                    top: `calc(${activePt.y}% - 10px)`,
                  }}
                >
                  {activePt.v} connections
                </div>
              )}
              <span className="cb-faint absolute left-0 top-0 text-[11px]">{maxVal}</span>
              <span className="cb-faint absolute bottom-0 left-0 text-[11px]">{minVal}</span>
            </>
          )}
        </div>
        <p className="cb-faint mt-3 text-xs">Real open TCP connections on this laptop over time.</p>
      </motion.section>

      {/* Row 3: Apps + Wi-Fi Devices + Latest AI Verdicts */}
      <motion.section
        className="cb-pane col-span-12 flex flex-col p-5 lg:col-span-4"
        initial={{ opacity: 0, y: 18 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.65, ease: EXPO, delay: 0.22 }}
      >
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-[15px] font-semibold">Apps using internet</h2>
          <button type="button" onClick={() => onSelectNav("traffic")} className="cb-muted text-xs font-semibold hover:underline cursor-pointer">
            All →
          </button>
        </div>
        <div className="space-y-2.5 text-sm">
          {topApps.map((a: any) => {
            const ipList = (a.ips && a.ips.length > 0 ? a.ips : a.sample_ip ? [a.sample_ip] : []).slice(0, 2);
            return (
              <div key={a.app_name} className="cb-well flex items-center justify-between gap-3 rounded-xl px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="truncate font-semibold text-white">{a.app_name}</span>
                    {a.started_at && <span className="cb-faint shrink-0 font-mono text-xs">{a.started_at}</span>}
                  </div>
                  <div className="cb-faint truncate font-mono text-xs">{ipList.join(", ") || a.exe}</div>
                </div>
                <span className="shrink-0 font-semibold tabular-nums">{a.connection_count}</span>
              </div>
            );
          })}
        </div>
      </motion.section>

      <motion.section
        className="cb-pane col-span-12 flex flex-col p-5 lg:col-span-4"
        initial={{ opacity: 0, y: 18 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.65, ease: EXPO, delay: 0.26 }}
      >
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-base font-semibold">Connected Wi-Fi devices</h2>
          <button type="button" onClick={() => onSelectNav("wifi")} className="cb-muted text-xs font-semibold hover:underline cursor-pointer">
            Scan →
          </button>
        </div>
        <div className="space-y-2.5 text-sm">
          {devices.map((d: any) => {
            const label = d.is_self
              ? `${d.hostname || "This Laptop"} (You)`
              : d.is_gateway
              ? "Wi-Fi Router"
              : d.hostname && d.hostname !== "Unknown Manufacturer"
              ? d.hostname
              : d.device_type || "Connected Device";
            const statusText = d.is_self
              ? "This PC"
              : d.is_gateway
              ? "Router"
              : d.trust_status === "UNKNOWN"
              ? "Unknown"
              : d.trust_status === "BLOCKED"
              ? "Blocked"
              : "Trusted";
            return (
              <div key={d.ip} className="cb-well flex items-center justify-between gap-3 rounded-xl px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="truncate font-semibold text-white">{label}</span>
                    {d.started_at && <span className="cb-faint shrink-0 font-mono text-xs">{d.started_at}</span>}
                  </div>
                  <div className="cb-faint truncate font-mono text-xs">
                    {d.ip}{d.vendor && d.vendor !== label ? ` · ${d.vendor}` : ""}
                  </div>
                </div>
                <span
                  className="shrink-0 rounded-full px-2.5 py-0.5 text-xs font-semibold"
                  style={{
                    background:
                      d.trust_status === "UNKNOWN" || d.trust_status === "BLOCKED"
                        ? "var(--cb-down-soft)"
                        : "var(--cb-up-soft)",
                    color:
                      d.trust_status === "UNKNOWN" || d.trust_status === "BLOCKED"
                        ? "var(--cb-down)"
                        : "var(--cb-up)",
                  }}
                >
                  {statusText}
                </span>
              </div>
            );
          })}
        </div>
      </motion.section>

      <motion.section
        className="cb-pane col-span-12 flex flex-col p-5 lg:col-span-4"
        initial={{ opacity: 0, y: 18 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.65, ease: EXPO, delay: 0.3 }}
      >
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-base font-semibold">Latest AI verdicts</h2>
          <span className="cb-faint text-xs">{verdicts.length} scored</span>
        </div>
        <div className="space-y-2.5 text-sm">
          {verdicts.length === 0 && (
            <div className="cb-faint py-6 text-center text-sm">Press Start Live Scan to score live traffic.</div>
          )}
          {verdicts.slice(0, 6).map((v) => {
            const bad = v.decision === "ANOMALOUS";
            const t = formatLocalTime(v.timestamp);
            const title = bad
              ? v.attack_label && v.attack_label !== "Normal Baseline Traffic"
                ? v.attack_label
                : "Suspicious Activity"
              : "Normal";
            const targetName =
              v.destination_name && v.destination_name !== "Public Internet Host"
                ? `${v.destination_name} (${v.destination_ip}:${v.destination_port})`
                : `${v.source_ip} → ${v.destination_ip}:${v.destination_port}`;
            return (
              <button
                key={v.id}
                type="button"
                onClick={() => bad && onSelectNav("alerts")}
                className={`cb-well flex w-full items-center justify-between gap-2 rounded-xl px-3.5 py-2.5 text-left transition-colors ${
                  bad ? "cursor-pointer hover:bg-rose-500/15" : "cursor-default"
                }`}
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate font-semibold" style={{ color: bad ? "var(--cb-down)" : "var(--cb-up)" }}>
                      {title}
                    </span>
                    {t && <span className="cb-faint shrink-0 font-mono text-xs">{t}</span>}
                  </div>
                  <div className="cb-faint truncate font-mono text-xs">{targetName}</div>
                </div>
                <span className="shrink-0 font-mono text-xs font-semibold">{Math.round((v.anomaly_score || 0) * 100)}%</span>
              </button>
            );
          })}
        </div>
      </motion.section>
    </div>
  );
}

/* =========================================================================
   Main Corbel-Themed NEXUS-NDR Shell
   ========================================================================= */
export function CorbelNexusShell({
  activeNav,
  onSelectNav,
  userName = "User",
  onSwitchProfile,
  monitorStatus = "STOPPED",
  monitorLoading = false,
  onToggleMonitor,
  sessionInfo,
  detectionResults = [],
  alertsList = [],
  alertsCount = 0,
  unknownWifiCount = 0,
  onSelectAlert,
  children,
}: CorbelNexusProps) {
  const rootRef = useRef<HTMLDivElement>(null);
  const [bell, setBell] = useState(false);

  useEffect(() => {
    if (!bell) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setBell(false);
    };
    const onDown = (e: PointerEvent) => {
      if (!(e.target as HTMLElement).closest("[data-cb-bell]")) setBell(false);
    };
    window.addEventListener("keydown", onKey);
    window.addEventListener("pointerdown", onDown);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("pointerdown", onDown);
    };
  }, [bell]);

  const [liveApps, setLiveApps] = useState<any>(null);
  const [liveWifi, setLiveWifi] = useState<any>(null);
  const [history, setHistory] = useState<number[]>([]);

  useEffect(() => {
    let alive = true;
    const pollApps = () => {
      fetch("/api/live/apps")
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (alive && d) {
            setLiveApps(d);
            setHistory((h) => [...h, d.total_connections ?? 0].slice(-30));
          }
        })
        .catch(() => {});
    };
    const pollWifi = () => {
      fetch("/api/live/wifi-devices?probe=false")
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (alive && d) setLiveWifi(d);
        })
        .catch(() => {});
    };
    pollApps();
    pollWifi();
    const id1 = window.setInterval(pollApps, 5000);
    const id2 = window.setInterval(pollWifi, 10000);
    return () => {
      alive = false;
      window.clearInterval(id1);
      window.clearInterval(id2);
    };
  }, []);

  const isRunning = monitorStatus === "RUNNING";

  return (
    <MotionConfig reducedMotion="user">
      <div
        ref={rootRef}
        data-theme="dark"
        data-palette="ocean"
        className="cb relative isolate min-h-screen w-full min-w-0 overflow-x-clip lg:h-[100dvh] lg:overflow-hidden"
      >
        <style>{STYLE}</style>
        <div className="cb-mesh pointer-events-none fixed inset-0 -z-10 overflow-hidden lg:absolute" aria-hidden="true">
          <i />
          <i />
          <i />
        </div>

        <div className="relative flex w-full flex-col lg:h-full">
          {/* Single Left Floating Corbel Dock (Desktop) / Bottom Bar (Mobile) */}
          <div className="fixed inset-x-0 bottom-3 z-40 flex justify-center lg:absolute lg:inset-x-auto lg:bottom-0 lg:left-4 lg:top-0 lg:items-center">
            <motion.nav
              aria-label="Navigation"
              data-cb-bell=""
              className="relative flex gap-1.5 rounded-full bg-[var(--cb-dock)] p-2 text-[var(--cb-on-dock)] shadow-[0_20px_40px_-18px_rgba(10,20,30,.5)] lg:flex-col lg:p-2.5 backdrop-blur-md"
              initial={{ opacity: 0, scale: 0.92 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ duration: 0.6, ease: EXPO }}
            >
              <button type="button" onClick={() => onSelectNav("dashboard")} aria-current={activeNav === "dashboard" ? "page" : undefined} className="cb-dock-btn">
                <LayoutGrid size={22} />
                <span className="cb-tipr">Overview</span>
              </button>
              <button type="button" onClick={() => onSelectNav("traffic")} aria-current={activeNav === "traffic" ? "page" : undefined} className="cb-dock-btn">
                <Radio size={22} />
                <span className="cb-tipr">Live Apps &amp; Scan</span>
              </button>
              <button type="button" onClick={() => onSelectNav("wifi")} aria-current={activeNav === "wifi" ? "page" : undefined} className="cb-dock-btn">
                <Wifi size={22} />
                {unknownWifiCount > 0 && <span className="absolute right-[10px] top-[10px] h-2.5 w-2.5 rounded-full bg-amber-300" />}
                <span className="cb-tipr">Wi-Fi Devices</span>
              </button>
              <button type="button" onClick={() => onSelectNav("alerts")} aria-current={activeNav === "alerts" ? "page" : undefined} className="cb-dock-btn">
                <ShieldAlert size={22} />
                {alertsCount > 0 && <span className="absolute right-[10px] top-[10px] h-2.5 w-2.5 rounded-full bg-rose-400" />}
                <span className="cb-tipr">Alerts ({alertsCount})</span>
              </button>
              <button type="button" onClick={() => onSelectNav("about")} aria-current={activeNav === "about" ? "page" : undefined} className="cb-dock-btn">
                <Info size={22} />
                <span className="cb-tipr">About</span>
              </button>

              <span className="mx-1 my-2 w-px bg-white/15 lg:mx-2.5 lg:my-1 lg:h-px lg:w-auto" aria-hidden="true" />

              <button
                type="button"
                onClick={() => setBell((b) => !b)}
                className="cb-dock-btn"
              >
                <Bell size={22} />
                {alertsCount > 0 && <span className="absolute right-[10px] top-[10px] h-2.5 w-2.5 rounded-full bg-rose-400" />}
                <span className="cb-tipr">Live Alerts ({alertsCount})</span>
              </button>

              {onSwitchProfile && (
                <button type="button" onClick={onSwitchProfile} className="cb-dock-btn">
                  <UserCheck size={22} />
                  <span className="cb-tipr">Switch Profile</span>
                </button>
              )}

              {/* Real Alerts Bell Popover */}
              <AnimatePresence>
                {bell && (
                  <motion.div
                    className="cb-float absolute bottom-[calc(100%+10px)] left-1/2 w-80 -translate-x-1/2 overflow-hidden rounded-2xl text-[var(--cb-text)] lg:bottom-auto lg:left-[calc(100%+14px)] lg:top-1/2 lg:translate-x-0 lg:-translate-y-1/2"
                    initial={{ opacity: 0, scale: 0.95 }}
                    animate={{ opacity: 1, scale: 1 }}
                    exit={{ opacity: 0, scale: 0.95 }}
                  >
                    <div className="flex items-center justify-between border-b border-[var(--cb-line)] px-4 py-3">
                      <b className="text-sm font-bold">Live Alerts ({alertsCount})</b>
                      <button
                        type="button"
                        onClick={() => {
                          setBell(false);
                          onSelectNav("alerts");
                        }}
                        className="text-xs font-semibold text-[var(--cb-primary-ink)] hover:underline cursor-pointer"
                      >
                        View all
                      </button>
                    </div>
                    <div className="max-h-72 overflow-y-auto">
                      {alertsList.length === 0 ? (
                        <div className="cb-faint p-4 text-center text-xs">No open alerts right now.</div>
                      ) : (
                        alertsList.slice(0, 5).map((a) => (
                          <button
                            key={a.id}
                            type="button"
                            onClick={() => {
                              setBell(false);
                              onSelectAlert?.(a.id);
                            }}
                            className="flex w-full items-start gap-2.5 border-b border-[var(--cb-line)] px-4 py-3 text-left text-xs hover:bg-[var(--cb-well)] last:border-b-0 cursor-pointer"
                          >
                            <ShieldAlert size={15} className="mt-0.5 shrink-0 text-rose-400" />
                            <div className="min-w-0">
                              <div className="truncate font-semibold">{a.attack_label || "Suspicious Activity"}</div>
                              <div className="cb-faint truncate font-mono text-[11px]">
                                {a.source_ip} → {a.destination_ip}:{a.destination_port}
                              </div>
                            </div>
                          </button>
                        ))
                      )}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </motion.nav>
          </div>

          {/* Main Centered Balanced-Width Content */}
          <main className="cb-scroll min-w-0 flex-1 px-5 pb-28 pt-6 sm:px-8 lg:overflow-y-auto lg:pb-10 lg:pl-[112px] lg:pr-8 lg:pt-7">
            <div className="mx-auto w-full max-w-[1360px]">
              <div className="mb-6 flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <RiseTitle text={PAGE_TITLES[activeNav] || "Overview"} />
                <div className="cb-muted truncate text-xs">
                  NEXUS-NDR{liveWifi?.wifi_name ? ` · Wi-Fi: ${liveWifi.wifi_name}` : ""}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <div className="inline-flex h-[36px] items-center gap-2 rounded-full bg-[var(--cb-mint)] pl-3 pr-3.5 text-[13px] font-semibold text-[#14202a]">
                  <span className="cb-ping relative h-[7px] w-[7px] rounded-full bg-current" aria-hidden="true" />
                  <Odometer value={liveApps?.total_connections ?? 0} />
                  <span className="font-medium max-md:hidden">live</span>
                </div>

                {onToggleMonitor && (
                  <button
                    type="button"
                    disabled={monitorLoading}
                    onClick={onToggleMonitor}
                    className={`cb-btn ${isRunning ? "bg-rose-600 text-white hover:bg-rose-500" : "cb-btn-ink"}`}
                  >
                    {isRunning ? <Square size={13} className="fill-current" /> : <Play size={13} className="fill-current" />}
                    <span>{isRunning ? "Stop Live Scan" : "Start Live Scan"}</span>
                  </button>
                )}

                <span
                  className="grid h-9 w-9 place-items-center rounded-full bg-[var(--cb-glass-2)] text-xs font-bold shadow-[inset_0_0_0_1px_var(--cb-rim)]"
                  title={userName}
                >
                  {initialsOf(userName)}
                </span>
              </div>
            </div>

            <AnimatePresence mode="wait" initial={false}>
              <motion.div
                key={activeNav}
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6, transition: { duration: 0.16 } }}
                transition={{ duration: 0.35, ease: EXPO }}
                className="w-full"
              >
                {activeNav === "dashboard" ? (
                  <CorbelOverview
                    monitorStatus={monitorStatus}
                    sessionInfo={sessionInfo}
                    detectionResults={detectionResults}
                    alertsCount={alertsCount}
                    onSelectNav={onSelectNav}
                    liveApps={liveApps}
                    liveWifi={liveWifi}
                    history={history}
                  />
                ) : (
                  <div className="w-full">{children}</div>
                )}
              </motion.div>
            </AnimatePresence>
            </div>
          </main>
        </div>
      </div>
    </MotionConfig>
  );
}

export default CorbelNexusShell;
