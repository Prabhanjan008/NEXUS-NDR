"use client";

import React from "react";
import { Play, Square } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  SidebarInset,
  SidebarProvider,
  SidebarTrigger,
} from "@/components/ui/app-1-utils/sidebar";
import { App1Sidebar } from "@/components/ui/app-1-utils/app-1-sidebar";
import LiveOverview from "@/components/overview/LiveOverview";

const TAB_TITLES: Record<string, string> = {
  dashboard: "Overview",
  traffic: "Live Apps & Scan",
  wifi: "Home Wi-Fi Devices",
  alerts: "Alerts",
  about: "About",
};

export interface App1Props {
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
    total_flows_scored?: number;
    threshold_used?: number;
  } | null;
  alertsSummary?: {
    total_open?: number;
    total_alerts?: number;
  } | null;
  wifiSummary?: {
    total_devices?: number;
    unknown_count?: number;
  } | null;
  appsSummary?: {
    total_apps?: number;
    total_connections?: number;
  } | null;
  alertsList?: any[];
  detectionResults?: any[];
  sessionInfo?: any;
  classifierMetrics?: {
    model_name?: string;
    accuracy?: number;
    macro_f1?: number;
  } | null;
  sessionDevicesCount?: number;
  monitorStatus?: string;
  onToggleMonitor?: () => void;
  monitorLoading?: boolean;
  onSimulateAttacks?: () => void;
  onOpenLanding?: () => void;
  onSwitchProfile?: () => void;
  profileLabel?: string;
  userName?: string;
  onSelectDetection?: (det: any) => void;
  onSelectAlert?: (alertId: string) => void;
  activeNav?: string;
  onSelectNav?: (nav: string) => void;
  children?: React.ReactNode;
}

export function App1({
  stats,
  detectionStatus,
  alertsSummary,
  wifiSummary = null,
  appsSummary = null,
  alertsList = [],
  detectionResults = [],
  sessionInfo,
  classifierMetrics = null,
  sessionDevicesCount = 0,
  monitorStatus = "STOPPED",
  onToggleMonitor,
  monitorLoading = false,
  onSimulateAttacks,
  onOpenLanding,
  onSwitchProfile,
  profileLabel,
  userName,
  onSelectAlert,
  activeNav = "dashboard",
  onSelectNav,
  children,
}: App1Props = {}) {
  const isRunning = monitorStatus === "RUNNING";
  const pageTitle = TAB_TITLES[activeNav] || "Overview";

  return (
    <SidebarProvider>
      <App1Sidebar
        activeNav={activeNav}
        onSelectNav={onSelectNav}
        alertsCount={alertsSummary?.total_open || 0}
        unknownWifiCount={wifiSummary?.unknown_count || 0}
        onOpenLanding={onOpenLanding}
        onSwitchProfile={onSwitchProfile}
        profileLabel={profileLabel}
        userName={userName}
      />
      <SidebarInset className="min-w-0 bg-[#07080d]">
        <header className="sticky top-0 z-10 flex h-16 items-center gap-3 border-b border-white/10 bg-[#07080d]/90 backdrop-blur-md px-4 sm:px-6">
          <SidebarTrigger aria-label="Toggle navigation" />
          <h1 className="text-base font-semibold tracking-tight text-white">
            {pageTitle}
          </h1>

          <div className="ml-auto flex items-center gap-3">
            {onToggleMonitor && (
              <Button
                variant={isRunning ? "destructive" : "default"}
                size="sm"
                onClick={onToggleMonitor}
                disabled={monitorLoading}
                className="gap-2 text-xs font-medium h-9 px-4 rounded-full"
              >
                {isRunning ? (
                  <>
                    <Square className="h-3 w-3 fill-current" />
                    <span>Stop Live Scan</span>
                  </>
                ) : (
                  <>
                    <Play className="h-3 w-3 fill-current" />
                    <span>Start Live Scan</span>
                  </>
                )}
              </Button>
            )}
          </div>
        </header>

        <main className="flex flex-1 flex-col p-4 sm:p-6 md:p-8 bg-[#07080d]">
          {activeNav === "dashboard" ? (
            <LiveOverview
              monitorStatus={monitorStatus}
              sessionInfo={sessionInfo}
              detectionResults={detectionResults}
              onSelectNav={onSelectNav}
            />
          ) : (
            <div className="mx-auto w-full max-w-6xl">{children}</div>
          )}
        </main>
      </SidebarInset>
    </SidebarProvider>
  );
}

export default App1;
