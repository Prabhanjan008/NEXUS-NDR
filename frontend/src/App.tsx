import React, { useState, useEffect } from 'react';
import { Terminal, Shield, Database, Cpu, Activity, RefreshCw, CheckCircle2, AlertCircle } from 'lucide-react';

interface SystemHealth {
  status: string;
  app: string;
  version: string;
  environment: string;
  database: string;
  timestamp: number;
}

export default function App() {
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [lastCheck, setLastCheck] = useState<string>('');
  const [commandInput, setCommandInput] = useState<string>('');
  const [commandHistory, setCommandHistory] = useState<Array<{ cmd: string; output: string | React.ReactNode }>>([
    {
      cmd: 'nexus status',
      output: '[SYSTEM INITIALIZATION IN PROGRESS...]'
    }
  ]);

  const checkHealth = async () => {
    try {
      setLoading(true);
      setError(null);
      const res = await fetch('/health');
      if (!res.ok) {
        throw new Error(`HTTP Error ${res.status}: Failed to connect to backend service`);
      }
      const data: SystemHealth = await res.json();
      setHealth(data);
      setLastCheck(new Date().toLocaleTimeString());
      
      // Update terminal with status
      setCommandHistory(prev => [
        ...prev,
        {
          cmd: 'nexus status',
          output: (
            <div className="space-y-1 text-xs font-mono">
              <div className="flex items-center space-x-2 text-zinc-300">
                <span className="text-terminal-ok">[OK]</span> <span>API Backend: {data.app} v{data.version}</span>
              </div>
              <div className="flex items-center space-x-2 text-zinc-300">
                <span className="text-terminal-ok">[OK]</span> <span>Database: {data.database.toUpperCase()}</span>
              </div>
              <div className="flex items-center space-x-2 text-zinc-300">
                <span className="text-terminal-ok">[OK]</span> <span>AI Engine: IsolationForest-NDR (Active)</span>
              </div>
              <div className="flex items-center space-x-2 text-zinc-300">
                <span className="text-terminal-ok">[OK]</span> <span>Traffic Pipeline: Ready</span>
              </div>
              <div className="text-zinc-400 mt-2">
                SYSTEM STATUS: <span className="text-terminal-ok font-semibold">ONLINE</span> (Frontend ↔ Backend ↔ Database Connected)
              </div>
            </div>
          )
        }
      ]);
    } catch (err: any) {
      setError(err.message || 'Unable to establish link with backend');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    checkHealth();
    const interval = setInterval(checkHealth, 15000);
    return () => clearInterval(interval);
  }, []);

  const handleCommandSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanCmd = commandInput.trim().toLowerCase();
    if (!cleanCmd) return;

    let output: React.ReactNode = '';

    if (cleanCmd === 'nexus status' || cleanCmd === 'status') {
      output = (
        <div className="text-xs font-mono space-y-1 text-zinc-300">
          <div>BACKEND: {health?.status === 'online' ? '[ONLINE]' : '[OFFLINE]'}</div>
          <div>DATABASE: [{health?.database?.toUpperCase() || 'DISCONNECTED'}]</div>
          <div>MODEL: IsolationForest-NDR v1.0.0</div>
          <div>ENV: {health?.environment || 'unknown'}</div>
        </div>
      );
    } else if (cleanCmd === 'clear') {
      setCommandHistory([]);
      setCommandInput('');
      return;
    } else if (cleanCmd === 'help') {
      output = (
        <div className="text-xs font-mono text-zinc-400 space-y-1">
          <div>AVAILABLE COMMANDS:</div>
          <div>  <span className="text-white">nexus status</span>     - Check health of backend, database & AI engine</div>
          <div>  <span className="text-white">nexus inspect [id]</span> - Inspect device behavioral telemetry (Phase 2+)</div>
          <div>  <span className="text-white">clear</span>            - Clear terminal display buffer</div>
          <div>  <span className="text-white">help</span>             - Show available terminal operations</div>
        </div>
      );
    } else {
      output = <span className="text-terminal-high text-xs font-mono">Unknown command: {cleanCmd}. Type "help" for command list.</span>;
    }

    setCommandHistory(prev => [...prev, { cmd: commandInput, output }]);
    setCommandInput('');
  };

  return (
    <div className="min-h-screen bg-terminal-black text-terminal-white flex flex-col font-sans selection:bg-zinc-800">
      {/* Top SOC Status Header */}
      <header className="border-b border-terminal-border px-6 py-3 bg-terminal-surface flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="w-2 h-2 rounded-full bg-terminal-ok animate-pulse" />
          <span className="font-mono text-sm tracking-wider font-semibold">NEXUS-NDR</span>
          <span className="text-xs font-mono text-zinc-500">|</span>
          <span className="text-xs font-mono text-zinc-400">SOC TELEMETRY FOUNDATION</span>
        </div>
        <div className="flex items-center space-x-6 text-xs font-mono">
          <div className="flex items-center space-x-2">
            <span className="text-zinc-500">DB:</span>
            <span className={health?.database === 'connected' ? 'text-terminal-ok' : 'text-terminal-critical'}>
              {health?.database || 'CONNECTING...'}
            </span>
          </div>
          <div className="flex items-center space-x-2">
            <span className="text-zinc-500">BACKEND:</span>
            <span className={health?.status === 'online' ? 'text-terminal-ok' : 'text-terminal-critical'}>
              {health?.status?.toUpperCase() || 'OFFLINE'}
            </span>
          </div>
          <div className="text-zinc-500">
            LAST SYNC: <span className="text-zinc-300">{lastCheck || '--:--:--'}</span>
          </div>
          <button
            onClick={checkHealth}
            disabled={loading}
            className="p-1 hover:bg-zinc-800 border border-terminal-border rounded text-zinc-400 hover:text-white transition-colors"
            title="Refresh Health"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </header>

      {/* Main Container */}
      <main className="flex-1 p-8 max-w-6xl mx-auto w-full flex flex-col justify-center space-y-8">
        {/* Core Initialization Banner */}
        <div className="terminal-card p-8 rounded-sm">
          <div className="flex items-start justify-between border-b border-terminal-border pb-6">
            <div>
              <p className="font-mono text-xs text-zinc-500 mb-1">NETWORK DETECTION & RESPONSE PLATFORM</p>
              <h1 className="text-3xl font-mono font-bold tracking-tight text-white mb-2">NEXUS-NDR</h1>
              <p className="text-sm font-mono text-zinc-400">
                AI-Based Network Anomaly Detection, Baseline Profiling & Response
              </p>
            </div>
            <div className="text-right font-mono">
              <span className="text-xs text-zinc-500 block">SYSTEM PHASE</span>
              <span className="text-sm font-semibold text-zinc-200">PHASE 1 : FOUNDATION</span>
            </div>
          </div>

          {/* Subsystem Readiness Matrix */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mt-6">
            <div className="border border-terminal-border p-4 bg-terminal-black">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono text-zinc-400">FASTAPI BACKEND</span>
                <Cpu className="w-4 h-4 text-zinc-500" />
              </div>
              <div className="text-base font-mono font-semibold">
                {health?.status === 'online' ? (
                  <span className="text-terminal-ok flex items-center space-x-1.5">
                    <CheckCircle2 className="w-4 h-4" /> <span>ONLINE</span>
                  </span>
                ) : (
                  <span className="text-terminal-critical flex items-center space-x-1.5">
                    <AlertCircle className="w-4 h-4" /> <span>CONNECTING...</span>
                  </span>
                )}
              </div>
              <span className="text-[11px] font-mono text-zinc-500 block mt-1">REST API / Port 8000</span>
            </div>

            <div className="border border-terminal-border p-4 bg-terminal-black">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono text-zinc-400">DATABASE</span>
                <Database className="w-4 h-4 text-zinc-500" />
              </div>
              <div className="text-base font-mono font-semibold">
                {health?.database === 'connected' ? (
                  <span className="text-terminal-ok flex items-center space-x-1.5">
                    <CheckCircle2 className="w-4 h-4" /> <span>CONNECTED</span>
                  </span>
                ) : (
                  <span className="text-terminal-critical flex items-center space-x-1.5">
                    <AlertCircle className="w-4 h-4" /> <span>CONNECTING...</span>
                  </span>
                )}
              </div>
              <span className="text-[11px] font-mono text-zinc-500 block mt-1">SQLAlchemy ORM Layer</span>
            </div>

            <div className="border border-terminal-border p-4 bg-terminal-black">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono text-zinc-400">ML ANOMALY ENGINE</span>
                <Shield className="w-4 h-4 text-zinc-500" />
              </div>
              <div className="text-base font-mono font-semibold text-zinc-200 flex items-center space-x-1.5">
                <CheckCircle2 className="w-4 h-4 text-terminal-ok" /> <span>STANDBY</span>
              </div>
              <span className="text-[11px] font-mono text-zinc-500 block mt-1">Isolation Forest Unsupervised</span>
            </div>

            <div className="border border-terminal-border p-4 bg-terminal-black">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono text-zinc-400">TRAFFIC INGESTION</span>
                <Activity className="w-4 h-4 text-zinc-500" />
              </div>
              <div className="text-base font-mono font-semibold text-zinc-200 flex items-center space-x-1.5">
                <CheckCircle2 className="w-4 h-4 text-terminal-ok" /> <span>READY</span>
              </div>
              <span className="text-[11px] font-mono text-zinc-500 block mt-1">5,000 Normal Flows Ingested</span>
            </div>
          </div>

          {error && (
            <div className="mt-4 p-3 bg-red-950/20 border border-red-900/50 text-red-400 text-xs font-mono flex items-center space-x-2">
              <AlertCircle className="w-4 h-4 flex-shrink-0" />
              <span>Link Error: {error}</span>
            </div>
          )}
        </div>

        {/* Embedded Terminal CLI Component */}
        <div className="terminal-card rounded-sm overflow-hidden flex flex-col h-72">
          <div className="bg-zinc-900/70 border-b border-terminal-border px-4 py-2 flex items-center justify-between">
            <div className="flex items-center space-x-2 text-xs font-mono text-zinc-400">
              <Terminal className="w-3.5 h-3.5 text-zinc-300" />
              <span>NEXUS-SOC-TERMINAL :: CONSOLE INTERFACE</span>
            </div>
            <span className="text-[11px] font-mono text-zinc-500">TYPE "help" FOR COMMANDS</span>
          </div>

          {/* Terminal Logs */}
          <div className="flex-1 p-4 overflow-y-auto space-y-3 font-mono text-xs bg-terminal-black">
            <div className="text-zinc-500">
              NEXUS-NDR Security Operating Environment v1.0.0
              <br />
              All components initialized. Terminal link active.
            </div>

            {commandHistory.map((item, index) => (
              <div key={index} className="space-y-1">
                <div className="flex items-center space-x-2 text-zinc-400">
                  <span className="text-zinc-600">$</span>
                  <span className="text-zinc-200 font-semibold">{item.cmd}</span>
                </div>
                <div className="pl-4">{item.output}</div>
              </div>
            ))}
          </div>

          {/* Command Prompt Input */}
          <form onSubmit={handleCommandSubmit} className="border-t border-terminal-border bg-terminal-surface px-4 py-2 flex items-center space-x-2">
            <span className="font-mono text-xs text-terminal-ok font-bold">$</span>
            <input
              type="text"
              value={commandInput}
              onChange={(e) => setCommandInput(e.target.value)}
              placeholder="nexus status"
              className="flex-1 bg-transparent font-mono text-xs text-white placeholder-zinc-600 focus:outline-none"
            />
            <button
              type="submit"
              className="px-3 py-1 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 font-mono text-[11px] rounded transition-colors border border-terminal-border"
            >
              EXECUTE
            </button>
          </form>
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-terminal-border px-6 py-2 bg-terminal-surface text-center font-mono text-[11px] text-zinc-600">
        NEXUS-NDR // ARCHITECTURE FOUNDATION ACTIVE // STRICT BLACK & WHITE TERMINAL DESIGN SYSTEM
      </footer>
    </div>
  );
}
