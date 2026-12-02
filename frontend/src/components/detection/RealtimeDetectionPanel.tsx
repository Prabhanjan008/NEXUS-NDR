import React, { useState } from 'react';
import {
  Shield,
  Activity,
  AlertCircle,
  RefreshCw,
} from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { FlowInvestigationModal } from './FlowInvestigationModal';

export interface DetectionStatus {
  status: string;
  is_ready: boolean;
  model_version: string;
  calibration_version: string;
  threshold_used: number;
  threshold_strategy: string;
  threshold_percentile?: number;
  total_flows_scored: number;
  normal_flows_count: number;
  anomalous_flows_count: number;
  duplicates_prevented: number;
  test_flows_rejected: number;
  model_errors_count: number;
  recent_detections_cached: number;
  initialized_at: string | null;
  load_error: string | null;
  source_type_filter: string;
  sample_data_used: boolean;
}

export interface DetectionResultItem {
  id: string;
  event_id: string;
  timestamp: string | null;
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  protocol: string;
  traffic_scope: string;
  packet_count: number;
  byte_count: number;
  duration: number;
  anomaly_score: number;
  threshold: number;
  decision: 'ANOMALOUS' | 'NORMAL';
  model_prediction: number;
  model_version: string;
  calibration_version: string;
  source_type: string;
  severity?: string;
  status?: string;
  alert_status?: string;
  packets_per_sec?: number;
  bytes_per_sec?: number;
  attack_type?: string;
  attack_label?: string;
  mitre_id?: string;
  mitre_tactic?: string;
  confidence?: number;
  risk_score?: number;
}

interface RealtimeDetectionPanelProps {
  status: DetectionStatus | null;
  results: DetectionResultItem[];
  selectedDetection: DetectionResultItem | null;
  onSelectDetection: (detection: DetectionResultItem | null) => void;
  filter: 'ALL' | 'ANOMALOUS' | 'NORMAL';
  onFilterChange: (filter: 'ALL' | 'ANOMALOUS' | 'NORMAL') => void;
  isMonitorRunning?: boolean;
  error?: string | null;
  onRefresh?: () => void;
  loading?: boolean;
  sessionScope?: 'CURRENT' | 'ALL';
  onSessionScopeChange?: (scope: 'CURRENT' | 'ALL') => void;
  sessionInfo?: any;
}

export const RealtimeDetectionPanel: React.FC<RealtimeDetectionPanelProps> = ({
  status,
  results,
  selectedDetection,
  onSelectDetection,
  filter,
  onFilterChange,
  isMonitorRunning = false,
  error = null,
  onRefresh,
  loading = false,
  sessionScope = 'CURRENT',
  onSessionScopeChange,
  sessionInfo,
}) => {
  const dynamicThreshold = status?.threshold_used !== undefined && status?.threshold_used !== null ? status.threshold_used : 0.6176;

  return (
    <div className="space-y-6">
      {/* Backend API Error Banner */}
      {error && (
        <Card className="border-destructive/50 bg-destructive/10">
          <CardContent className="p-4 flex items-center justify-between gap-3 text-destructive">
            <div className="flex items-center gap-3">
              <AlertCircle className="w-5 h-5 shrink-0" />
              <div>
                <p className="font-semibold text-sm">BACKEND CONNECTION ERROR: {error}</p>
                <p className="text-xs text-muted-foreground mt-0.5">
                  Verify the FastAPI backend is running on port 8000.
                </p>
              </div>
            </div>
            {onRefresh && (
              <Button variant="outline" size="sm" onClick={onRefresh}>
                Retry
              </Button>
            )}
          </CardContent>
        </Card>
      )}

      {/* Model & Detection Metrics Cards - Streamlined 4-Card Layout */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="border-sky-950/60 bg-sky-950/10">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-xs font-medium text-sky-400 uppercase">AI Anomaly Engine</CardTitle>
            <Shield className="size-4 text-sky-400" />
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              <span className="text-lg font-bold font-mono tracking-tight text-foreground">
                Isolation Forest
              </span>
              <Badge variant="outline" className="text-[10px] text-emerald-400 border-emerald-900/50">
                ACTIVE
              </Badge>
            </div>
            <p className="text-[11px] text-muted-foreground mt-1">
              Cutoff: <span className="font-mono text-amber-400 font-semibold">{dynamicThreshold.toFixed(4)}</span> (P97 Baseline)
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-xs font-medium text-muted-foreground uppercase">Evaluated Flows</CardTitle>
            <span className="text-muted-foreground font-mono text-xs">#</span>
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold font-mono tracking-tight text-foreground">
              {(sessionScope === 'CURRENT' ? (sessionInfo?.flow_count ?? 0) : (status?.total_flows_scored ?? 0)).toLocaleString()}
            </p>
            <p className="text-[11px] text-muted-foreground mt-1">
              {sessionScope === 'CURRENT' ? 'Current live session' : 'All scored flows in database'}
            </p>
          </CardContent>
        </Card>

        <Card className="border-emerald-950/60 bg-emerald-950/10">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-xs font-medium text-emerald-400 uppercase">Normal Traffic</CardTitle>
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold font-mono tracking-tight text-emerald-400">
              {(sessionScope === 'CURRENT' ? (sessionInfo?.normal_count ?? 0) : (status?.normal_flows_count ?? 0)).toLocaleString()}
            </p>
            <p className="text-[11px] text-emerald-600/80 mt-1">Baseline safe behavior</p>
          </CardContent>
        </Card>

        <Card className="border-red-950/60 bg-red-950/10">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-xs font-medium text-red-400 uppercase">Threats Flagged</CardTitle>
            <span className="h-2 w-2 rounded-full bg-red-400 animate-pulse" />
          </CardHeader>
          <CardContent>
            <p className="text-2xl font-bold font-mono tracking-tight text-red-400">
              {(sessionScope === 'CURRENT' ? (sessionInfo?.anomalous_count ?? 0) : (status?.anomalous_flows_count ?? 0)).toLocaleString()}
            </p>
            <p className="text-[11px] text-red-500/80 mt-1">Statistical outliers (Score &ge; {dynamicThreshold.toFixed(4)})</p>
          </CardContent>
        </Card>
      </div>

      {/* Detections Stream & Filterable Table Card */}
      <Card>
        <CardHeader className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-border pb-4">
          <div>
            <div className="flex items-center gap-2">
              <CardTitle className="text-base font-semibold tracking-tight">Real-Time Flow Detections Stream</CardTitle>
              <Badge variant="outline" className="font-mono text-xs">
                {results.length} Flows
              </Badge>
            </div>
            <CardDescription className="mt-1">
              Live scored 5-tuple flow records evaluated by Isolation Forest in real time
            </CardDescription>
          </div>

          <div className="flex items-center gap-2">
            {/* Session Scope Toggle */}
            {onSessionScopeChange && (
              <div className="flex items-center rounded-lg border border-border bg-muted/40 p-0.5">
                <Button
                  variant={sessionScope === 'CURRENT' ? "default" : "ghost"}
                  size="sm"
                  onClick={() => onSessionScopeChange('CURRENT')}
                  className="h-7 text-xs px-2.5"
                >
                  ● Current Session
                </Button>
                <Button
                  variant={sessionScope === 'ALL' ? "default" : "ghost"}
                  size="sm"
                  onClick={() => onSessionScopeChange('ALL')}
                  className="h-7 text-xs px-2.5"
                >
                  All Historical
                </Button>
              </div>
            )}

            {/* Filter Toggle Buttons */}
            <div className="flex items-center rounded-lg border border-border bg-muted/40 p-0.5">
              <Button
                variant={filter === 'ALL' ? "default" : "ghost"}
                size="sm"
                onClick={() => onFilterChange('ALL')}
                className="h-7 text-xs px-2.5"
              >
                All
              </Button>
              <Button
                variant={filter === 'ANOMALOUS' ? "destructive" : "ghost"}
                size="sm"
                onClick={() => onFilterChange('ANOMALOUS')}
                className="h-7 text-xs px-2.5 text-red-400"
              >
                Anomalous
              </Button>
              <Button
                variant={filter === 'NORMAL' ? "default" : "ghost"}
                size="sm"
                onClick={() => onFilterChange('NORMAL')}
                className="h-7 text-xs px-2.5"
              >
                Normal
              </Button>
            </div>

            {onRefresh && (
              <Button
                variant="outline"
                size="icon"
                onClick={onRefresh}
                disabled={loading}
                className="h-8 w-8"
                title="Refresh Stream"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              </Button>
            )}
          </div>
        </CardHeader>

        <CardContent className="p-0">
          <div className="overflow-x-auto max-h-[550px] overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-card border-b border-border z-10">
                <tr className="text-muted-foreground text-[11px]">
                  <th className="py-3 px-4 font-medium">TIME</th>
                  <th className="py-3 px-4 font-medium">SOURCE IP:PORT</th>
                  <th className="py-3 px-4 font-medium">DESTINATION IP:PORT</th>
                  <th className="py-3 px-3 text-center font-medium">PROTO</th>
                  <th className="py-3 px-3 font-medium">THREAT / MITRE</th>
                  <th className="py-3 px-4 text-right font-medium">SCORE</th>
                  <th className="py-3 px-4 text-right font-medium">THRESHOLD</th>
                  <th className="py-3 px-3 text-center font-medium">DECISION</th>
                  <th className="py-3 px-4 text-center font-medium">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {results.length > 0 ? (
                  results.map((item) => {
                    const isAnomalous = item.decision === 'ANOMALOUS';

                    return (
                      <tr
                        key={item.id}
                        className={`hover:bg-muted/40 transition-colors font-mono ${
                          isAnomalous ? 'bg-red-950/15' : ''
                        }`}
                      >
                        <td className="py-2.5 px-4 text-muted-foreground text-[11px] whitespace-nowrap">
                          {item.timestamp ? new Date(item.timestamp).toLocaleTimeString() : '--:--:--'}
                        </td>
                        <td className="py-2.5 px-4 font-medium text-foreground whitespace-nowrap">
                          {item.source_ip}:{item.source_port}
                        </td>
                        <td className="py-2.5 px-4 text-muted-foreground whitespace-nowrap">
                          {item.destination_ip}:{item.destination_port}
                        </td>
                        <td className="py-2.5 px-3 text-center">
                          <Badge variant="outline" className="text-[10px] px-1.5 py-0">
                            {item.protocol}
                          </Badge>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          {item.attack_type && item.attack_type !== 'BENIGN_NORMAL' ? (
                            <div className="flex items-center gap-1.5">
                              <span className="text-[10px] font-semibold text-rose-300">
                                {item.attack_label || item.attack_type}
                              </span>
                              {item.mitre_id && item.mitre_id !== 'NONE' && (
                                <span className="text-[9px] px-1.5 py-0.5 rounded bg-sky-950/70 border border-sky-800/70 text-sky-300">
                                  {item.mitre_id}
                                </span>
                              )}
                            </div>
                          ) : (
                            <span className="text-[10px] text-emerald-500/80">Baseline</span>
                          )}
                        </td>
                        <td className={`py-2.5 px-4 text-right font-bold tabular-nums ${
                          isAnomalous ? 'text-red-400' : 'text-emerald-400'
                        }`}>
                          {item.anomaly_score.toFixed(4)}
                        </td>
                        <td className="py-2.5 px-4 text-right text-muted-foreground tabular-nums">
                          {item.threshold.toFixed(4)}
                        </td>
                        <td className="py-2.5 px-3 text-center">
                          <Badge
                            variant={isAnomalous ? "destructive" : "secondary"}
                            className="text-[10px] px-2 py-0.5 font-bold"
                          >
                            {item.decision}
                          </Badge>
                        </td>
                        <td className="py-2.5 px-4 text-center">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => onSelectDetection(item)}
                            className="h-6 text-[10px] px-2"
                          >
                            INSPECT
                          </Button>
                        </td>
                      </tr>
                    );
                  })
                ) : (
                  <tr>
                    <td colSpan={8} className="py-12 text-center text-muted-foreground">
                      No flow detection records matching current filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      {/* Modal */}
      <FlowInvestigationModal
        detection={selectedDetection}
        onClose={() => onSelectDetection(null)}
      />
    </div>
  );
};
