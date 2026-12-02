import {
  Radio,
  Wifi,
  Zap,
  ShieldAlert,
  Activity,
  Cpu,
  Tags,
  Database,
  Monitor,
  Server,
  Flame,
  Brain,
  Eye,
  Siren,
  Hand,
  ArrowRight,
  ArrowDown,
  Check,
  X,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { GlowCard } from "@/components/ui/interactive-tech-stack-bento-grid-with-hover-effects";

type Accent = "indigo" | "cyan" | "emerald" | "fuchsia" | "amber";

const COLORS: Record<Accent, string> = {
  indigo: "text-indigo-300 bg-indigo-500/15 border-indigo-400/30",
  cyan: "text-cyan-300 bg-cyan-500/15 border-cyan-400/30",
  emerald: "text-emerald-300 bg-emerald-500/15 border-emerald-400/30",
  fuchsia: "text-fuchsia-300 bg-fuchsia-500/15 border-fuchsia-400/30",
  amber: "text-amber-300 bg-amber-500/15 border-amber-400/30",
};

function IconBox({ icon: Icon, accent }: { icon: LucideIcon; accent: Accent }) {
  return (
    <div className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${COLORS[accent]}`}>
      <Icon className="h-5 w-5" />
    </div>
  );
}

function Heading({ children, note }: { children: React.ReactNode; note?: string }) {
  return (
    <div className="mb-4">
      <h3 className="text-lg font-semibold text-white">{children}</h3>
      {note && <p className="text-xs text-slate-400">{note}</p>}
    </div>
  );
}

const FLOW: Array<{ icon: LucideIcon; title: string; sub: string; accent: Accent }> = [
  { icon: Radio, title: "Watch", sub: "Reads your network", accent: "cyan" },
  { icon: Activity, title: "Measure", sub: "Packets, bytes, ports", accent: "indigo" },
  { icon: Eye, title: "Spot", sub: "Anything unusual?", accent: "amber" },
  { icon: Tags, title: "Name", sub: "Which attack is it?", accent: "fuchsia" },
  { icon: Siren, title: "Alert", sub: "Plain-English reason", accent: "amber" },
  { icon: Hand, title: "You decide", sub: "Block or Trust", accent: "emerald" },
];

const FEATURES: Array<{ icon: LucideIcon; title: string; line: string; accent: Accent }> = [
  { icon: Eye, title: "Overview", line: "Live AI safety gauge, connections graph, apps, and Wi-Fi at a glance.", accent: "indigo" },
  { icon: Radio, title: "Live Apps & Scan", line: "See which apps use your internet right now and score real packets.", accent: "cyan" },
  { icon: Wifi, title: "Wi-Fi Devices", line: "Find every device on your Wi-Fi/hotspot and spot intruders.", accent: "emerald" },
  { icon: ShieldAlert, title: "Real-Time Alerts & Pop-up", line: "Instant threat pop-up with Why/How details and 1-click Block.", accent: "fuchsia" },
];

const TOOLS: Array<{ icon: LucideIcon; name: string; job: string; accent: Accent }> = [
  { icon: Monitor, name: "React + TypeScript", job: "The website you see", accent: "cyan" },
  { icon: Server, name: "FastAPI (Python)", job: "The server behind it", accent: "emerald" },
  { icon: Radio, name: "Scapy", job: "Captures real packets", accent: "indigo" },
  { icon: Brain, name: "scikit-learn", job: "Trains the AI models", accent: "fuchsia" },
  { icon: Database, name: "SQLite", job: "Stores alerts and rules", accent: "amber" },
  { icon: Flame, name: "Windows Firewall", job: "Really blocks attackers", accent: "emerald" },
];

export default function AboutPanel() {
  return (
    <div className="space-y-5">
      {/* 1. FLOW DIAGRAM */}
      <GlowCard accent="indigo">
        <Heading note="Every alert goes through these 6 steps.">How it works</Heading>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          {FLOW.map((s, i) => (
            <div key={s.title} className="relative flex flex-col items-center rounded-2xl border border-white/10 bg-white/[0.03] px-3 py-4 text-center">
              <IconBox icon={s.icon} accent={s.accent} />
              <div className="mt-2 text-sm font-semibold text-white">
                <span className="mr-1 text-slate-500">{i + 1}.</span>
                {s.title}
              </div>
              <div className="mt-0.5 text-[11px] text-slate-400">{s.sub}</div>
              {i < FLOW.length - 1 && (
                <ArrowRight className="absolute -right-3 top-1/2 z-10 hidden h-4 w-4 -translate-y-1/2 text-slate-500 lg:block" />
              )}
            </div>
          ))}
        </div>
      </GlowCard>

      {/* 2. FEATURES */}
      <GlowCard accent="cyan">
        <Heading note="The four tabs of this app.">What it does</Heading>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {FEATURES.map((f) => (
            <div key={f.title} className="flex items-center gap-3 rounded-2xl border border-white/10 bg-white/[0.03] p-4">
              <IconBox icon={f.icon} accent={f.accent} />
              <div>
                <div className="text-sm font-semibold text-white">{f.title}</div>
                <div className="text-xs text-slate-400">{f.line}</div>
              </div>
            </div>
          ))}
        </div>
      </GlowCard>

      {/* 3. AI MODELS */}
      <GlowCard accent="fuchsia">
        <Heading note="Two small models team up. No ChatGPT, no internet needed.">The AI brain</Heading>
        <div className="grid grid-cols-1 items-stretch gap-3 md:grid-cols-[1fr_auto_1fr]">
          <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-4">
            <div className="flex items-center gap-3">
              <IconBox icon={Eye} accent="amber" />
              <div>
                <div className="text-sm font-semibold text-white">Model 1: Isolation Forest</div>
                <div className="text-[11px] text-amber-300">The Spotter</div>
              </div>
            </div>
            <p className="mt-3 text-xs text-slate-300">Learns what normal looks like, then flags anything strange.</p>
            <ul className="mt-2 space-y-1 text-xs">
              <li className="flex items-center gap-2 text-slate-300"><Check className="h-3.5 w-3.5 text-emerald-400" />Catches brand-new attacks</li>
              <li className="flex items-center gap-2 text-slate-300"><X className="h-3.5 w-3.5 text-rose-400" />Cannot name the attack</li>
            </ul>
          </div>

          <div className="flex items-center justify-center text-slate-500">
            <ArrowRight className="hidden h-5 w-5 md:block" />
            <ArrowDown className="h-5 w-5 md:hidden" />
          </div>

          <div className="rounded-2xl border border-white/10 bg-white/[0.03] p-4">
            <div className="flex items-center gap-3">
              <IconBox icon={Tags} accent="fuchsia" />
              <div>
                <div className="text-sm font-semibold text-white">Model 2: Random Forest</div>
                <div className="text-[11px] text-fuchsia-300">The Namer</div>
              </div>
            </div>
            <p className="mt-3 text-xs text-slate-300">Says exactly which of 9 attack types it is, and why.</p>
            <ul className="mt-2 space-y-1 text-xs">
              <li className="flex items-center gap-2 text-slate-300"><Check className="h-3.5 w-3.5 text-emerald-400" />Port scan, DDoS, brute force...</li>
              <li className="flex items-center gap-2 text-slate-300"><Check className="h-3.5 w-3.5 text-emerald-400" />Gives risk score and fix steps</li>
            </ul>
          </div>
        </div>
        <p className="mt-3 rounded-xl bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
          Note: trained on generated sample attacks, so the 100% score is a test result, not a real-world promise.
        </p>
      </GlowCard>

      {/* 4. TOOLS */}
      <GlowCard accent="emerald">
        <Heading note="What the project is built with.">Tools used</Heading>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {TOOLS.map((t) => (
            <div key={t.name} className="flex items-center gap-3 rounded-2xl border border-white/10 bg-white/[0.03] p-3.5">
              <IconBox icon={t.icon} accent={t.accent} />
              <div>
                <div className="text-sm font-semibold text-white">{t.name}</div>
                <div className="text-xs text-slate-400">{t.job}</div>
              </div>
            </div>
          ))}
        </div>
      </GlowCard>

      {/* 5. DATA SOURCES */}
      <GlowCard accent="amber">
        <Heading note="Where the numbers come from.">100% Real-Time Local Data</Heading>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="rounded-2xl border border-emerald-400/20 bg-emerald-500/5 p-4">
            <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-emerald-300"><Cpu className="h-4 w-4" />Live from your laptop</div>
            <ul className="space-y-1 text-xs text-slate-300">
              <li>Running apps, background tasks, and open TCP connections</li>
              <li>Wi-Fi / hotspot devices, hostnames, and MAC addresses</li>
            </ul>
          </div>
          <div className="rounded-2xl border border-cyan-400/20 bg-cyan-500/5 p-4">
            <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-cyan-300"><Zap className="h-4 w-4" />Live AI Packet Scoring</div>
            <ul className="space-y-1 text-xs text-slate-300">
              <li>Real packets captured during Live Scan (Scapy)</li>
              <li>Instant Threat Pop-up &amp; Windows Firewall blocking</li>
            </ul>
          </div>
        </div>
      </GlowCard>
    </div>
  );
}
