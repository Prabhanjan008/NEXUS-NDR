import React, { useState, useEffect, useCallback } from 'react';
import { Zap, Search, RefreshCw, CheckCircle2, Eye, Shield, Ban } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { GlowCard } from '@/components/ui/interactive-tech-stack-bento-grid-with-hover-effects';

interface AttackScenario {
  id: string;
  name: string;
  mitre_id: string;
  severity: string;
  default_count: number;
  summary: string;
}

interface SimulationResult {
  scenario: string;
  flows_injected: number;
  alerts_generated: number;
  detection_rate_pct: number;
  samples: Array<{
    event_id: string;
    alert_id: string | null;
    source_ip: string;
    destination_ip: string;
    destination_port: number;
    attack_label: string;
    mitre_id: string;
    confidence: number;
    risk_score: number;
  }>;
}

interface IpIntelLookup {
  intel: {
    ip: string;
    reputation: string;
    org_hint: string;
    country_hint: string;
    reputation_score: number;
    risk_tags: string[];
  };
  telemetry: {
    observed_flows: number;
    alerts_count: number;
  };
}

interface ThreatLabPanelProps {
  onSelectAlertId?: (alertId: string) => void;
  onDataUpdated?: () => void;
}

const SAMPLE_IPS = ['185.220.101.5', '194.26.29.112', '142.250.190.46', '10.0.0.5'];

export const ThreatLabPanel: React.FC<ThreatLabPanelProps> = ({
  onSelectAlertId,
  onDataUpdated,
}) => {
  const [scenarios, setScenarios] = useState<AttackScenario[]>([]);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [ipQuery, setIpQuery] = useState('185.220.101.5');
  const [ipIntel, setIpIntel] = useState<IpIntelLookup | null>(null);
  const [ipLoading, setIpLoading] = useState(false);
  const [blockedMsg, setBlockedMsg] = useState<string | null>(null);

  const handleBlockDemoAttacker = async (ip: string, label: string) => {
    const res = await fetch('/api/response/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, reason: `Blocked during live demo (${label})`, apply_firewall: true }),
    });
    if (res.ok) {
      const d = await res.json();
      setBlockedMsg(`Attacker ${ip} blocked! ${d.alerts_resolved} alerts resolved. ${d.message}`);
      onDataUpdated?.();
    }
  };

  useEffect(() => {
    fetch('/api/threat/scenarios')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => d?.scenarios && setScenarios(d.scenarios))
      .catch(() => {});
  }, []);

  const lookupIp = useCallback(async (ip: string) => {
    const clean = ip.trim();
    if (!clean) return;
    setIpLoading(true);
    try {
      const res = await fetch(`/api/threat/intel/${encodeURIComponent(clean)}`);
      if (res.ok) setIpIntel(await res.json());
    } finally {
      setIpLoading(false);
    }
  }, []);

  useEffect(() => {
    lookupIp('185.220.101.5');
  }, [lookupIp]);

  const runScenario = async (id: string) => {
    setRunningId(id);
    try {
      const res = await fetch('/api/threat/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario: id }),
      });
      if (res.ok) {
        setResult(await res.json());
        onDataUpdated?.();
      }
    } finally {
      setRunningId(null);
    }
  };

  return (
    <div className="space-y-8">
      {/* Simple Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white tracking-tight">
            Test Cyberattacks
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Pick any attack below to send simulated attack traffic and watch the AI detect and name it.
          </p>
        </div>
        <Button
          variant="destructive"
          size="sm"
          disabled={!!runningId}
          onClick={() => runScenario('ALL')}
          className="rounded-full px-5 gap-2 text-xs font-medium self-start sm:self-auto"
        >
          {runningId === 'ALL' ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Zap className="w-3.5 h-3.5 fill-current" />}
          Test All 8 Attacks
        </Button>
      </div>

      {/* Live Result Banner (only shown after running a test) */}
      {result && (
        <GlowCard accent="emerald">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-white/10">
            <div className="flex items-center gap-2.5">
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              <div>
                <div className="text-sm font-semibold text-white">
                  AI Caught {result.alerts_generated} of {result.flows_injected} Attack Flows ({result.detection_rate_pct}%)
                </div>
                <div className="text-xs text-slate-400">
                  Step 1: Attack sent → Step 2: AI flagged &amp; named it → Step 3: Click Inspect or Block Attacker below.
                </div>
              </div>
            </div>
            {result.samples[0] && (
              <Button
                variant="destructive"
                size="sm"
                onClick={() => handleBlockDemoAttacker(result.samples[0].source_ip, result.samples[0].attack_label)}
                className="rounded-full h-8 px-4 text-xs gap-1.5 bg-rose-600 hover:bg-rose-500"
              >
                <Ban className="w-3.5 h-3.5" />
                Block Attacker ({result.samples[0].source_ip})
              </Button>
            )}
          </div>

          {blockedMsg && (
            <div className="mt-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-200">
              {blockedMsg}
            </div>
          )}

          <div className="mt-4 grid gap-2 sm:grid-cols-2">
            {result.samples.slice(0, 6).map((s) => (
              <button
                key={s.event_id}
                type="button"
                disabled={!s.alert_id}
                onClick={() => s.alert_id && onSelectAlertId?.(s.alert_id)}
                className="flex items-center justify-between gap-3 rounded-xl border border-white/10 bg-black/40 px-3.5 py-2.5 text-left hover:border-emerald-400/50 transition-colors cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-white truncate">
                    {s.attack_label} <span className="text-sky-300 font-normal ml-1">{s.mitre_id}</span>
                  </div>
                  <div className="text-[11px] text-slate-400 font-mono truncate">
                    {s.source_ip} → {s.destination_ip}:{s.destination_port}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-xs font-semibold text-emerald-300">{Math.round(s.confidence * 100)}%</span>
                  <Eye className="w-3.5 h-3.5 text-slate-400" />
                </div>
              </button>
            ))}
          </div>
        </GlowCard>
      )}

      {/* Clean 2-Column / 4-Column Attack Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {scenarios.map((sc) => {
          const busy = runningId === sc.id;
          return (
            <div
              key={sc.id}
              className="rounded-2xl border border-white/10 bg-[#0b0d15] p-4 flex flex-col justify-between gap-4 hover:border-white/25 transition-colors"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-mono text-sky-300">{sc.mitre_id}</span>
                  <span
                    className={`text-[10px] font-medium px-2 py-0.5 rounded-full ${
                      sc.severity === 'CRITICAL'
                        ? 'bg-rose-500/20 text-rose-300'
                        : sc.severity === 'HIGH'
                        ? 'bg-orange-500/20 text-orange-300'
                        : 'bg-amber-500/20 text-amber-300'
                    }`}
                  >
                    {sc.severity}
                  </span>
                </div>
                <h3 className="text-sm font-semibold text-white">{sc.name}</h3>
                <p className="text-xs text-slate-400 leading-relaxed">{sc.summary}</p>
              </div>
              <Button
                variant="outline"
                size="sm"
                disabled={!!runningId}
                onClick={() => runScenario(sc.id)}
                className="w-full rounded-xl h-8 text-xs border-white/15 bg-white/5 hover:bg-white/10 text-white"
              >
                {busy ? 'Running...' : 'Run Test'}
              </Button>
            </div>
          );
        })}
      </div>

      {/* Simple IP Reputation Checker */}
      <GlowCard accent="cyan">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4">
          <div className="flex items-center gap-2.5">
            <Shield className="w-4 h-4 text-cyan-300" />
            <div>
              <h3 className="text-sm font-semibold text-white">Check an IP Address</h3>
              <p className="text-xs text-slate-400">Find out if an IP belongs to a trusted service, your local network, or a known attacker.</p>
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              lookupIp(ipQuery);
            }}
            className="flex gap-2 w-full md:w-auto"
          >
            <Input
              value={ipQuery}
              onChange={(e) => setIpQuery(e.target.value)}
              placeholder="e.g. 185.220.101.5"
              className="font-mono text-xs h-9 bg-black/50 border-white/15 w-full md:w-52"
            />
            <Button type="submit" size="sm" disabled={ipLoading} className="h-9 px-4 gap-1.5 text-xs">
              <Search className="w-3.5 h-3.5" />
              Check
            </Button>
          </form>
        </div>

        <div className="flex flex-wrap gap-2 mb-4">
          {SAMPLE_IPS.map((ip) => (
            <button
              key={ip}
              type="button"
              onClick={() => {
                setIpQuery(ip);
                lookupIp(ip);
              }}
              className="text-[11px] font-mono px-2.5 py-1 rounded-full border border-white/10 bg-black/40 text-slate-300 hover:border-cyan-400/50 hover:text-white transition-colors cursor-pointer"
            >
              {ip}
            </button>
          ))}
        </div>

        {ipIntel && (
          <div className="rounded-xl border border-white/10 bg-black/40 p-4 flex flex-wrap items-center justify-between gap-4 text-xs">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5">
                <span className="font-mono text-sm font-semibold text-white">{ipIntel.intel.ip}</span>
                <span
                  className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${
                    ipIntel.intel.reputation === 'MALICIOUS'
                      ? 'bg-rose-500/20 text-rose-300'
                      : ipIntel.intel.reputation === 'TRUSTED'
                      ? 'bg-emerald-500/20 text-emerald-300'
                      : ipIntel.intel.reputation === 'INTERNAL'
                      ? 'bg-sky-500/20 text-sky-300'
                      : 'bg-slate-700/50 text-slate-200'
                  }`}
                >
                  {ipIntel.intel.reputation}
                </span>
              </div>
              <div className="text-slate-300">
                {ipIntel.intel.org_hint} · {ipIntel.intel.country_hint}
              </div>
            </div>

            <div className="flex items-center gap-6 text-slate-400">
              <div>
                <div className="text-[11px]">Flows seen</div>
                <div className="text-sm font-semibold text-white">{ipIntel.telemetry.observed_flows}</div>
              </div>
              <div>
                <div className="text-[11px]">Alerts</div>
                <div className={`text-sm font-semibold ${ipIntel.telemetry.alerts_count > 0 ? 'text-rose-300' : 'text-emerald-300'}`}>
                  {ipIntel.telemetry.alerts_count}
                </div>
              </div>
            </div>
          </div>
        )}
      </GlowCard>
    </div>
  );
};

export default ThreatLabPanel;
