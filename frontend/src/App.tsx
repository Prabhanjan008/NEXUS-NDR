import React, { useState, useEffect, useCallback, useRef } from 'react';
import { AlertInvestigationPanel } from './components/alerts/AlertInvestigationPanel';
import { ThreatPopupModal } from './components/alerts/ThreatPopupModal';
import { LiveScanPanel } from './components/scan/LiveScanPanel';
import { WifiDevicesPanel } from './components/wifi/WifiDevicesPanel';
import AboutPanel from './components/about/AboutPanel';
import { IncidentsPanel, GroupedIncident } from './components/threats/IncidentsPanel';
import DigitalSerenity from '@/components/ui/digital-serenity-animated-landing-page';
import { CorbelNexusShell } from '@/components/ui/corbel-nexus-shell';
import { ProfileSelector, PROFILES, UserProfile } from './components/profile/ProfileSelector';

interface DashboardStats {
  devices_count: number;
  events_count: number;
  total_bytes: number;
  total_packets: number;
  internal_flows: number;
  external_flows: number;
}

export default function App() {
  const initialView = (() => {
    try {
      return new URLSearchParams(window.location.search).get('view');
    } catch {
      return null;
    }
  })();
  const [stage, setStage] = useState<'welcome' | 'profile' | 'dashboard'>(() =>
    initialView && ['dashboard', 'traffic', 'wifi', 'alerts', 'about'].includes(initialView)
      ? 'dashboard'
      : initialView === 'profile'
      ? 'profile'
      : 'welcome'
  );
  const [selectedProfile, setSelectedProfile] = useState<UserProfile>(() => {
    try {
      const savedId = window.localStorage.getItem('nexus_profile_id');
      const found = PROFILES.find((p) => p.id === savedId);
      if (found) return found;
    } catch {
      // ignore storage errors
    }
    return PROFILES[0];
  });
  const [userName, setUserName] = useState<string>(() => {
    try {
      return window.localStorage.getItem('nexus_user_name') || '';
    } catch {
      return '';
    }
  });
  const [activeTab, setActiveTab] = useState<'dashboard' | 'traffic' | 'wifi' | 'alerts' | 'about'>(() =>
    initialView && ['dashboard', 'traffic', 'wifi', 'alerts', 'about'].includes(initialView)
      ? (initialView as 'dashboard' | 'traffic' | 'wifi' | 'alerts' | 'about')
      : 'dashboard'
  );

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [detectionStatus, setDetectionStatus] = useState<any>(null);
  const [detectionResults, setDetectionResults] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<GroupedIncident[]>([]);
  const [openIncidentsCount, setOpenIncidentsCount] = useState(0);
  const [wifiSummary, setWifiSummary] = useState<{ total_devices: number; unknown_count: number } | null>(null);
  const [classifierMetrics, setClassifierMetrics] = useState<{ accuracy?: number; macro_f1?: number } | null>(null);

  const [monitorStatus, setMonitorStatus] = useState<'RUNNING' | 'STOPPED'>('STOPPED');
  const [monitorData, setMonitorData] = useState<any>(null);
  const [sessionInfo, setSessionInfo] = useState<any>(null);
  const [monitorLoading, setMonitorLoading] = useState(false);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [popupIncident, setPopupIncident] = useState<GroupedIncident | null>(null);
  const [loading, setLoading] = useState(false);
  const inFlightRef = useRef(false);
  const seenIncidentKeysRef = useRef<Set<string>>(new Set());
  const initializedIncidentsRef = useRef(false);
  const lastPopupClosedAtRef = useRef<number>(0);

  const fetchData = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setLoading(true);
    try {
      // Independent non-blocking fetches so no slow endpoint can ever freeze Live Scan or UI
      await Promise.allSettled([
        fetch('/api/traffic/live-monitor/status')
          .then((r) => (r.ok ? r.json() : null))
          .then((d) => {
            if (!d) return;
            setMonitorData(d);
            setSessionInfo(d.session || null);
            setMonitorStatus(d.status === 'RUNNING' ? 'RUNNING' : 'STOPPED');
          }),

        fetch('/api/ml/detection/results?limit=40')
          .then((r) => (r.ok ? r.json() : null))
          .then((d) => {
            if (d) setDetectionResults(d.results || d.items || []);
          }),

        fetch('/api/dashboard/stats')
          .then((r) => (r.ok ? r.json() : null))
          .then((d) => {
            if (d) setStats(d);
          }),

        fetch('/api/ml/detection/status')
          .then((r) => (r.ok ? r.json() : null))
          .then((d) => {
            if (d) setDetectionStatus(d);
          }),

        fetch('/api/response/incidents?status=OPEN&limit=20')
          .then((r) => (r.ok ? r.json() : null))
          .then((incData) => {
            if (!incData) return;
            const list: GroupedIncident[] = incData.incidents || [];
            setIncidents(list);
            setOpenIncidentsCount(incData.open_incidents ?? 0);

            if (!initializedIncidentsRef.current) {
              list.forEach((inc) => seenIncidentKeysRef.current.add(inc.incident_key));
              initializedIncidentsRef.current = true;
            } else {
              const cooldownDone = Date.now() - lastPopupClosedAtRef.current > 60000;
              const newest = list.find(
                (inc) =>
                  !seenIncidentKeysRef.current.has(inc.incident_key) &&
                  (inc.severity === 'CRITICAL' ||
                    inc.severity === 'HIGH' ||
                    inc.source_ip.startsWith('192.168.') ||
                    inc.source_ip.startsWith('10.') ||
                    inc.source_ip.startsWith('172.'))
              );
              list.forEach((inc) => seenIncidentKeysRef.current.add(inc.incident_key));
              if (newest && cooldownDone) {
                setPopupIncident((curr) => curr ?? newest);
              }
            }
          }),

        fetch('/api/live/wifi-devices?probe=false')
          .then((r) => (r.ok ? r.json() : null))
          .then((w) => {
            if (w) setWifiSummary({ total_devices: w.total_devices ?? 0, unknown_count: w.unknown_count ?? 0 });
          }),
      ]);
    } finally {
      inFlightRef.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    fetch('/api/threat/classifier/status')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d?.metrics) {
          setClassifierMetrics({
            accuracy: d.metrics.accuracy,
            macro_f1: d.metrics.macro_f1,
          });
        }
      })
      .catch(() => {});
  }, [fetchData]);

  useEffect(() => {
    const interval = window.setInterval(fetchData, monitorStatus === 'RUNNING' ? 5000 : 15000);
    return () => window.clearInterval(interval);
  }, [fetchData, monitorStatus]);

  const toggleLiveMonitor = async (iface?: string) => {
    setMonitorLoading(true);
    try {
      const endpoint =
        monitorStatus === 'RUNNING' ? '/api/traffic/live-monitor/stop' : '/api/traffic/live-monitor/start';
      const bodyPayload: Record<string, any> = { inactivity_timeout: 2.0 };
      if (iface) bodyPayload.iface = iface;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: monitorStatus === 'RUNNING' ? undefined : JSON.stringify(bodyPayload),
      });
      if (res.ok) {
        const d = await res.json();
        const nowRunning = d.status === 'RUNNING';
        setMonitorStatus(nowRunning ? 'RUNNING' : 'STOPPED');
        if (nowRunning) setActiveTab('traffic');
        await fetchData();
      }
    } finally {
      setMonitorLoading(false);
    }
  };

  const handleSelectNav = (nav: string) => {
    if (nav === 'alerts:demo' || nav === 'alerts') {
      setActiveTab('alerts');
    } else {
      setActiveTab(nav as any);
    }
  };

  const handleQuickTrust = async (ip: string) => {
    await fetch('/api/response/trust', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, reason: 'Trusted from Live Scan' }),
    });
    await fetchData();
  };

  const handleQuickBlock = async (ip: string) => {
    await fetch('/api/response/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, reason: 'Blocked from Live Scan', apply_firewall: true }),
    });
    await fetchData();
  };

  if (stage === 'welcome') {
    return (
      <DigitalSerenity
        onEnterConsole={() => {
          setStage('profile');
        }}
      />
    );
  }

  if (stage === 'profile') {
    return (
      <ProfileSelector
        initialDisplayName={userName}
        onBack={() => setStage('welcome')}
        onSelectProfile={(profile, displayName) => {
          const cleanName = displayName.trim() || 'User';
          setSelectedProfile(profile);
          setUserName(cleanName);
          try {
            window.localStorage.setItem('nexus_profile_id', profile.id);
            window.localStorage.setItem('nexus_user_name', cleanName);
          } catch {
            // ignore storage errors
          }
          setActiveTab(profile.defaultTab);
          setStage('dashboard');
        }}
      />
    );
  }

  const bentoAlerts = incidents.map((inc) => ({
    id: inc.sample_alert_id,
    source_ip: `${inc.source_name} (${inc.hit_count}x)`,
    destination_ip: inc.destination_ip,
    destination_port: inc.destination_port,
    severity: inc.severity,
    anomaly_score: inc.risk_score / 100,
    attack_label: inc.attack_label,
    attack_type: inc.attack_type,
    mitre_id: inc.mitre_id,
  }));

  return (
    <div className="min-h-screen">
      <CorbelNexusShell
        activeNav={activeTab}
        onSelectNav={handleSelectNav}
        userName={userName}
        profileLabel={selectedProfile.name}
        onSwitchProfile={() => setStage('profile')}
        monitorStatus={monitorStatus}
        monitorLoading={monitorLoading}
        onToggleMonitor={() => toggleLiveMonitor()}
        sessionInfo={sessionInfo}
        detectionResults={detectionResults}
        alertsList={bentoAlerts}
        alertsCount={openIncidentsCount}
        unknownWifiCount={wifiSummary?.unknown_count ?? 0}
        onSelectAlert={(id) => setSelectedAlertId(id)}
      >
        {/* TAB 2: GLASSWIRE-STYLE LIVE APPS & PACKET SCANNER */}
        {activeTab === 'traffic' && (
          <LiveScanPanel
            monitorStatus={monitorStatus}
            monitorLoading={monitorLoading}
            onToggleMonitor={toggleLiveMonitor}
            monitorData={monitorData}
            sessionInfo={sessionInfo}
            detectionResults={detectionResults}
            onRefresh={fetchData}
            onQuickTrust={handleQuickTrust}
            onQuickBlock={handleQuickBlock}
            loading={loading}
          />
        )}

        {/* TAB 3: HOME WI-FI DEVICE & INTRUDER SCANNER */}
        {activeTab === 'wifi' && <WifiDevicesPanel onDataChanged={fetchData} />}

        {activeTab === 'about' && <AboutPanel />}

        {/* TAB 4: DEDICATED REAL-TIME ALERTS SECTION */}
        {activeTab === 'alerts' && (
          <IncidentsPanel
            onInspectAlert={(id) => setSelectedAlertId(id)}
            onDataChanged={fetchData}
          />
        )}
      </CorbelNexusShell>

      {/* Clean 3-Part Threat Details Modal */}
      {selectedAlertId && (
        <AlertInvestigationPanel
          alertId={selectedAlertId}
          onClose={() => setSelectedAlertId(null)}
          onAlertUpdated={fetchData}
        />
      )}

      {/* Auto Live Threat Pop-up whenever a new threat appears */}
      {popupIncident && !selectedAlertId && (
        <ThreatPopupModal
          incident={popupIncident}
          onClose={() => {
            seenIncidentKeysRef.current.add(popupIncident.incident_key);
            lastPopupClosedAtRef.current = Date.now();
            setPopupIncident(null);
          }}
          onActionDone={fetchData}
        />
      )}
    </div>
  );
}
