import React, { useState, useEffect, useCallback } from 'react';
import {
  Wifi,
  Router,
  Laptop,
  Smartphone,
  Cpu,
  HelpCircle,
  ShieldCheck,
  Ban,
  Unlock,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { GlowCard } from '@/components/ui/interactive-tech-stack-bento-grid-with-hover-effects';

interface WifiDevice {
  ip: string;
  mac: string;
  vendor: string;
  device_type: string;
  hostname: string;
  is_self: boolean;
  is_gateway: boolean;
  policy: string;
  trust_status: 'SELF' | 'ROUTER' | 'TRUSTED' | 'BLOCKED' | 'UNKNOWN';
  started_at?: string;
}

interface WifiScanResponse {
  wifi_name?: string;
  local_ip: string;
  gateway_ip: string | null;
  subnet: string;
  total_devices: number;
  unknown_count: number;
  trusted_count: number;
  blocked_count: number;
  devices: WifiDevice[];
  scanned_at: string;
}

interface WifiDevicesPanelProps {
  onDataChanged?: () => void;
}

function DeviceIcon({ type, status }: { type: string; status: string }) {
  const lower = type.toLowerCase();
  if (status === 'ROUTER' || lower.includes('router')) return <Router className="w-5 h-5 text-sky-300" />;
  if (status === 'SELF' || lower.includes('laptop') || lower.includes('pc')) return <Laptop className="w-5 h-5 text-indigo-300" />;
  if (lower.includes('phone') || lower.includes('mobile') || lower.includes('iphone') || lower.includes('android')) {
    return <Smartphone className="w-5 h-5 text-emerald-300" />;
  }
  if (lower.includes('iot') || lower.includes('smart') || lower.includes('echo') || lower.includes('tv')) {
    return <Cpu className="w-5 h-5 text-amber-300" />;
  }
  return <HelpCircle className="w-5 h-5 text-amber-300" />;
}

export const WifiDevicesPanel: React.FC<WifiDevicesPanelProps> = ({ onDataChanged }) => {
  const [data, setData] = useState<WifiScanResponse | null>(null);
  const [scanning, setScanning] = useState(false);
  const [busyIp, setBusyIp] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast(null), 4500);
  };

  const runScan = useCallback(async (probe: boolean) => {
    setScanning(true);
    try {
      const res = await fetch(`/api/live/wifi-devices?probe=${probe ? 'true' : 'false'}`);
      if (res.ok) {
        setData(await res.json());
      }
    } finally {
      setScanning(false);
    }
  }, []);

  useEffect(() => {
    runScan(false);
  }, [runScan]);

  const handleTrustDevice = async (dev: WifiDevice) => {
    setBusyIp(dev.ip);
    try {
      const res = await fetch('/api/response/trust', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: dev.ip, reason: `My Wi-Fi Device (${dev.vendor})` }),
      });
      if (res.ok) {
        showToast(`Marked ${dev.ip} (${dev.vendor}) as your trusted device.`);
        await runScan(false);
        onDataChanged?.();
      }
    } finally {
      setBusyIp(null);
    }
  };

  const handleBlockDevice = async (dev: WifiDevice) => {
    setBusyIp(dev.ip);
    try {
      const res = await fetch('/api/response/block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ip: dev.ip,
          reason: `Unknown Wi-Fi Device (${dev.vendor})`,
          apply_firewall: true,
        }),
      });
      if (res.ok) {
        const d = await res.json();
        showToast(`Blocked ${dev.ip}. ${d.message}`);
        await runScan(false);
        onDataChanged?.();
      }
    } finally {
      setBusyIp(null);
    }
  };

  const handleResetDevice = async (dev: WifiDevice) => {
    setBusyIp(dev.ip);
    try {
      const res = await fetch(`/api/response/policy/${encodeURIComponent(dev.ip)}`, { method: 'DELETE' });
      if (res.ok) {
        showToast(`Reset trust/block rule for ${dev.ip}.`);
        await runScan(false);
        onDataChanged?.();
      }
    } finally {
      setBusyIp(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Scanner Summary Header Card */}
      <GlowCard accent={data && data.unknown_count > 0 ? 'amber' : 'cyan'}>
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-5 pb-5 border-b border-white/10">
          <div className="flex items-start gap-4">
            <div className="mt-0.5 flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-cyan-400/40 bg-cyan-500/15 text-cyan-300">
              <Wifi className={`h-6 w-6 ${scanning ? 'animate-pulse' : ''}`} />
            </div>
            <div>
              <h2 className="text-xl font-semibold text-white">Home Wi-Fi Device Scanner</h2>
              <p className="text-xs text-slate-400 mt-1">
                {data?.wifi_name ? (
                  <>
                    Connected to <strong className="text-white">{data.wifi_name}</strong> ({data.subnet || 'detecting...'}) — see every phone, laptop, and router on your network.
                  </>
                ) : (
                  <>
                    See every phone, laptop, and router connected to your Wi-Fi ({data?.subnet || 'detecting...'}) and spot unknown devices.
                  </>
                )}
              </p>
            </div>
          </div>

          <Button
            variant="default"
            size="sm"
            disabled={scanning}
            onClick={() => runScan(true)}
            className="h-10 rounded-full px-6 text-xs font-semibold gap-2 shrink-0"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
            {scanning ? 'Scanning Wi-Fi...' : 'Scan My Wi-Fi Now'}
          </Button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-5">
          <div className="rounded-2xl border border-white/10 bg-black/35 p-4">
            <div className="text-xs text-slate-400">Devices Found</div>
            <div className="mt-1 text-2xl font-semibold text-white tabular-nums">
              {data?.total_devices ?? 0}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Last scan {data?.scanned_at || '--'}</div>
          </div>

          <div className="rounded-2xl border border-white/10 bg-black/35 p-4">
            <div className="text-xs text-slate-400">Trusted / Known</div>
            <div className="mt-1 text-2xl font-semibold text-emerald-300 tabular-nums">
              {data?.trusted_count ?? 0}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Router, your PC &amp; approved</div>
          </div>

          <div className="rounded-2xl border border-white/10 bg-black/35 p-4">
            <div className="text-xs text-slate-400">New / Unknown</div>
            <div className={`mt-1 text-2xl font-semibold tabular-nums ${(data?.unknown_count ?? 0) > 0 ? 'text-amber-300' : 'text-slate-300'}`}>
              {data?.unknown_count ?? 0}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Review to spot intruders</div>
          </div>

          <div className="rounded-2xl border border-white/10 bg-black/35 p-4">
            <div className="text-xs text-slate-400">Blocked</div>
            <div className="mt-1 text-2xl font-semibold text-rose-300 tabular-nums">
              {data?.blocked_count ?? 0}
            </div>
            <div className="text-[11px] text-slate-500 mt-0.5">Quarantined IPs</div>
          </div>
        </div>
      </GlowCard>

      {toast && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{toast}</span>
        </div>
      )}

      {/* Devices Grid */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {(data?.devices || []).map((dev) => {
          const busy = busyIp === dev.ip;
          const badge =
            dev.trust_status === 'SELF'
              ? { label: 'This Laptop', cls: 'bg-indigo-500/20 text-indigo-200 border-indigo-400/30' }
              : dev.trust_status === 'ROUTER'
              ? { label: 'Wi-Fi Router', cls: 'bg-sky-500/20 text-sky-200 border-sky-400/30' }
              : dev.trust_status === 'TRUSTED'
              ? { label: 'My Device', cls: 'bg-emerald-500/20 text-emerald-200 border-emerald-400/30' }
              : dev.trust_status === 'BLOCKED'
              ? { label: 'Blocked', cls: 'bg-rose-500/20 text-rose-200 border-rose-400/30' }
              : { label: 'New / Unknown', cls: 'bg-amber-500/20 text-amber-200 border-amber-400/40' };

          return (
            <div
              key={dev.ip}
              className={`rounded-2xl border bg-[#0b0d15] p-5 flex flex-col justify-between gap-4 transition-colors ${
                dev.trust_status === 'UNKNOWN'
                  ? 'border-amber-500/35 hover:border-amber-400/60'
                  : dev.trust_status === 'BLOCKED'
                  ? 'border-rose-500/40'
                  : 'border-white/10 hover:border-white/20'
              }`}
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/10 bg-black/50">
                      <DeviceIcon type={dev.device_type} status={dev.trust_status} />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-white truncate">{dev.hostname || dev.device_type}</div>
                      <div className="text-xs text-slate-400 truncate">
                        {dev.device_type}{dev.vendor && dev.vendor !== dev.hostname ? ` · ${dev.vendor}` : ''}
                      </div>
                    </div>
                  </div>
                  <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-medium border ${badge.cls}`}>
                    {badge.label}
                  </span>
                </div>

                <div className="rounded-xl border border-white/5 bg-black/40 p-3 space-y-1 text-xs font-mono">
                  <div className="flex justify-between">
                    <span className="text-slate-500">IP Address</span>
                    <span className="text-white font-semibold">{dev.ip}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-500">MAC Address</span>
                    <span className="text-slate-300">{dev.mac}</span>
                  </div>
                  {dev.started_at && (
                    <div className="flex justify-between">
                      <span className="text-slate-500">First Seen</span>
                      <span className="text-cyan-300">{dev.started_at}</span>
                    </div>
                  )}
                </div>
              </div>

              {!dev.is_self && !dev.is_gateway && (
                <div className="flex items-center gap-2 pt-1">
                  {dev.trust_status === 'UNKNOWN' && (
                    <>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => handleTrustDevice(dev)}
                        className="flex-1 h-8 rounded-xl text-xs gap-1.5 border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20"
                      >
                        <ShieldCheck className="w-3.5 h-3.5" />
                        My Device
                      </Button>
                      <Button
                        variant="destructive"
                        size="sm"
                        disabled={busy}
                        onClick={() => handleBlockDevice(dev)}
                        className="flex-1 h-8 rounded-xl text-xs gap-1.5 bg-rose-600 hover:bg-rose-500"
                      >
                        <Ban className="w-3.5 h-3.5" />
                        Block
                      </Button>
                    </>
                  )}
                  {(dev.trust_status === 'TRUSTED' || dev.trust_status === 'BLOCKED') && (
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={busy}
                      onClick={() => handleResetDevice(dev)}
                      className="w-full h-8 rounded-xl text-xs gap-1.5 border-white/15 text-slate-300 hover:bg-white/10"
                    >
                      <Unlock className="w-3.5 h-3.5" />
                      {dev.trust_status === 'BLOCKED' ? 'Unblock Device' : 'Remove Trusted Status'}
                    </Button>
                  )}
                </div>
              )}

              {(dev.is_self || dev.is_gateway) && (
                <div className="text-[11px] text-slate-500 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                  <span>{dev.is_self ? 'Protected by NEXUS-NDR' : 'Primary network gateway'}</span>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {data && data.devices.length <= 2 && (
        <div className="rounded-xl border border-white/10 bg-[#0b0d15] p-4 text-xs text-slate-400 flex items-center gap-2.5">
          <AlertTriangle className="w-4 h-4 text-amber-300 shrink-0" />
          <span>
            Only seeing your laptop &amp; router? Click <strong className="text-white">Scan My Wi-Fi Now</strong> above to actively ping your subnet and discover awake phones, tablets, and laptops on your Wi-Fi!
          </span>
        </div>
      )}
    </div>
  );
};

export default WifiDevicesPanel;
