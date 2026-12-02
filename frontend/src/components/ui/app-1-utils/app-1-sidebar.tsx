"use client";

import * as React from "react";
import {
  LayoutGrid,
  Radio,
  Wifi,
  ShieldAlert,
  UserCheck,
  Info,
} from "lucide-react";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/app-1-utils/sidebar";
import { Badge } from "@/components/ui/badge";

interface App1SidebarProps {
  activeNav?: string;
  onSelectNav?: (nav: string) => void;
  alertsCount?: number;
  unknownWifiCount?: number;
  onOpenLanding?: () => void;
  onSwitchProfile?: () => void;
  profileLabel?: string;
  userName?: string;
}

export function App1Sidebar({
  activeNav = "dashboard",
  onSelectNav,
  alertsCount = 0,
  unknownWifiCount = 0,
  onOpenLanding,
  onSwitchProfile,
  profileLabel = "Security Analyst",
  userName = "Prabhanjan",
}: App1SidebarProps) {
  const navItems = [
    { id: "dashboard", label: "Overview", icon: LayoutGrid },
    { id: "traffic", label: "Live Apps & Scan", icon: Radio },
    { id: "wifi", label: "Wi-Fi Devices", icon: Wifi, count: unknownWifiCount, variant: "secondary" as const },
    { id: "alerts", label: "Alerts", icon: ShieldAlert, count: alertsCount, variant: "destructive" as const },
  ];

  return (
    <Sidebar variant="inset">
      <SidebarHeader className="border-b border-white/10 px-4 py-4">
        <div className="flex flex-col">
          <span className="font-semibold text-base tracking-tight text-white">
            NEXUS-NDR
          </span>
          <span className="text-[11px] text-slate-400">
            AI Network Shield
          </span>
        </div>
      </SidebarHeader>

      <SidebarContent className="pt-3">
        <SidebarGroup>
          <SidebarGroupContent>
            <SidebarMenu className="gap-1.5">
              {navItems.map((item) => {
                const isActive = activeNav === item.id;
                return (
                  <SidebarMenuItem key={item.id}>
                    <SidebarMenuButton
                      isActive={isActive}
                      onClick={() => onSelectNav?.(item.id)}
                      className="h-10 px-3 text-sm data-[active=true]:bg-indigo-500/15 data-[active=true]:text-indigo-200 data-[active=true]:shadow-[inset_2px_0_0_0_rgb(129,140,248)]"
                    >
                      <item.icon className="h-4 w-4" />
                      <span className="flex-1 truncate">{item.label}</span>
                      {Boolean(item.count && item.count > 0) && (
                        <Badge
                          variant={item.variant || "destructive"}
                          className="ml-auto text-[10px] px-1.5 py-0 h-5"
                        >
                          {item.count}
                        </Badge>
                      )}
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                );
              })}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>

      <SidebarFooter className="border-t border-white/10 p-3 space-y-1.5">
        <div className="flex items-center gap-2.5 rounded-xl border border-white/10 bg-black/40 px-3 py-2">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-indigo-500/20 border border-indigo-400/30 text-indigo-200 text-xs font-semibold">
            {userName.slice(0, 2).toUpperCase()}
          </div>
          <div className="min-w-0 flex-1">
            <div className="truncate text-xs font-medium text-white">{userName}</div>
            <div className="truncate text-[10px] text-indigo-300">{profileLabel}</div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => onSelectNav?.("about")}
          className={`flex w-full items-center gap-2 rounded-lg px-3 py-1.5 text-xs transition-colors cursor-pointer ${
            activeNav === "about" ? "bg-white/10 text-white" : "text-slate-400 hover:bg-white/5 hover:text-white"
          }`}
        >
          <Info className="h-3.5 w-3.5" />
          <span>About</span>
        </button>

        {onSwitchProfile && (
          <button
            type="button"
            onClick={onSwitchProfile}
            className="flex w-full items-center gap-2 rounded-lg px-3 py-1.5 text-xs text-slate-400 hover:bg-white/5 hover:text-white transition-colors cursor-pointer"
          >
            <UserCheck className="h-3.5 w-3.5" />
            <span>Switch Profile</span>
          </button>
        )}

      </SidebarFooter>
    </Sidebar>
  );
}
