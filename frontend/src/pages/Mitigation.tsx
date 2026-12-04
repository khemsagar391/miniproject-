import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  Power,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Unlock,
} from 'lucide-react';
import {
  fetchBlockedFlows,
  fetchMitigationConfig,
  fetchMitigationHistory,
  fetchMitigationStats,
  unblockFlow,
  updateMitigationConfig,
} from '../api/client';
import type {
  BlockedFlow,
  MitigationAction,
  MitigationConfig,
  MitigationStats,
} from '../api/client';

interface Props {
  isBackendUp: boolean | null;
}

const Mitigation: React.FC<Props> = ({ isBackendUp }) => {
  const [config, setConfig] = useState<MitigationConfig | null>(null);
  const [stats, setStats] = useState<MitigationStats | null>(null);
  const [blockedFlows, setBlockedFlows] = useState<BlockedFlow[]>([]);
  const [history, setHistory] = useState<MitigationAction[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [isUpdating, setIsUpdating] = useState(false);
  const [unblockingId, setUnblockingId] = useState<number | null>(null);
  const [showActiveWarning, setShowActiveWarning] = useState(false);

  const applyMitigationSnapshot = (
    cfg: MitigationConfig,
    st: MitigationStats,
    blocked: BlockedFlow[],
    hist: MitigationAction[]
  ) => {
    setConfig(cfg);
    setStats(st);
    setBlockedFlows(blocked);
    setHistory(hist);
    setError(null);
  };

  const loadMitigationData = async () => {
    try {
      const [cfg, st, blocked, hist] = await Promise.all([
        fetchMitigationConfig(),
        fetchMitigationStats(),
        fetchBlockedFlows(),
        fetchMitigationHistory(100),
      ]);
      applyMitigationSnapshot(cfg, st, blocked, hist);
    } catch (err: any) {
      setError(err?.message || 'Unable to load mitigation telemetry');
    }
  };

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      try {
        const [cfg, st, blocked, hist] = await Promise.all([
          fetchMitigationConfig(),
          fetchMitigationStats(),
          fetchBlockedFlows(),
          fetchMitigationHistory(100),
        ]);
        if (!cancelled) {
          applyMitigationSnapshot(cfg, st, blocked, hist);
        }
      } catch (err: any) {
        if (!cancelled) {
          setError(err?.message || 'Unable to load mitigation telemetry');
        }
      }
    };
    void poll();
    const interval = setInterval(() => {
      void poll();
    }, 3000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  const handleToggleEnabled = async () => {
    if (!config) return;
    setIsUpdating(true);
    try {
      const updated = await updateMitigationConfig({
        mitigation_enabled: !config.mitigation_enabled,
      });
      setConfig(updated);
      await loadMitigationData();
    } catch (err: any) {
      setError(err?.message || 'Failed to toggle automatic mitigation');
    } finally {
      setIsUpdating(false);
    }
  };

  const handleSwitchToDryRun = async () => {
    setIsUpdating(true);
    setShowActiveWarning(false);
    try {
      const updated = await updateMitigationConfig({ dry_run: true });
      setConfig(updated);
      await loadMitigationData();
    } catch (err: any) {
      setError(err?.message || 'Failed to enable dry-run mode');
    } finally {
      setIsUpdating(false);
    }
  };

  const handleConfirmActiveMode = async () => {
    setIsUpdating(true);
    setShowActiveWarning(false);
    try {
      const updated = await updateMitigationConfig({ dry_run: false });
      setConfig(updated);
      await loadMitigationData();
    } catch (err: any) {
      setError(err?.message || 'Failed to enable active blocking mode');
    } finally {
      setIsUpdating(false);
    }
  };

  const handleUnblock = async (flowId: number) => {
    setUnblockingId(flowId);
    try {
      await unblockFlow(flowId);
      await loadMitigationData();
    } catch (err: any) {
      setError(err?.message || 'Failed to unblock flow');
    } finally {
      setUnblockingId(null);
    }
  };

  const formatTimestamp = (ts?: string | null) => {
    if (!ts) return '—';
    const utcTs = ts.endsWith('Z') ? ts : `${ts}Z`;
    const parsed = new Date(utcTs);
    if (Number.isNaN(parsed.getTime())) return ts;
    return parsed.toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  };

  const modeLabel = !config
    ? 'LOADING'
    : !config.mitigation_enabled
      ? 'DISABLED'
      : config.dry_run
        ? 'DRY-RUN'
        : 'ACTIVE BLOCKING';

  const modeColor = !config
    ? 'text-text-muted'
    : !config.mitigation_enabled
      ? 'text-text-muted'
      : config.dry_run
        ? 'text-status-anomaly'
        : 'text-status-threat';

  const modeAccent = !config || !config.mitigation_enabled
    ? 'bg-text-dim'
    : config.dry_run
      ? 'bg-status-anomaly'
      : 'bg-status-threat';

  if (isBackendUp === false) {
    return (
      <div className="bg-surface border border-status-threat-border rounded p-8 flex flex-col items-center justify-center text-center shadow-panel my-6">
        <div className="p-2.5 rounded-full bg-status-threat-subtle text-status-threat border border-status-threat-border mb-3">
          <ShieldAlert size={28} />
        </div>
        <h2 className="text-xs font-semibold text-text-primary uppercase tracking-wider">
          Mitigation Control Unavailable
        </h2>
        <p className="text-xs text-text-muted max-w-md mt-1 leading-relaxed">
          Cannot reach the FastAPI backend to load mitigation status or send flow control commands.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Error Alert */}
      {error && (
        <div className="bg-status-threat-subtle border border-status-threat-border rounded px-4 py-2.5 flex items-center justify-between text-xs text-status-threat">
          <div className="flex items-center gap-2 font-mono">
            <AlertTriangle size={14} />
            <span>{error}</span>
          </div>
          <button
            onClick={() => setError(null)}
            className="text-[11px] font-mono underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Active Mode Warning Banner */}
      {config && config.mitigation_enabled && !config.dry_run && (
        <div className="bg-status-threat-subtle border border-status-threat-border rounded p-3.5 flex items-start gap-3 shadow-panel">
          <AlertTriangle size={16} className="text-status-threat shrink-0 mt-0.5" />
          <div className="text-xs">
            <span className="font-semibold text-status-threat uppercase tracking-wide">
              Active SDN Blocking Enabled:
            </span>{' '}
            <span className="text-text-secondary">
              Confirmed malicious 5-tuple flows will automatically trigger high-priority OpenFlow DROP rules on connected switches for{' '}
              <code className="font-mono text-text-primary">{config.block_duration_sec}s</code>.
            </span>
          </div>
        </div>
      )}

      {/* Summary Metrics */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <SummaryCard
          label="Attacks Detected"
          value={stats?.total_attacks_detected ?? 0}
          subtext="Non-benign SDN detections"
          valueColor={(stats?.total_attacks_detected ?? 0) > 0 ? 'text-status-threat' : 'text-text-primary'}
          accentColor="bg-status-threat"
        />
        <SummaryCard
          label="Mitigation Actions"
          value={stats?.total_mitigation_actions ?? 0}
          subtext={`${stats?.blocked_count ?? 0} blocked · ${stats?.proposed_count ?? 0} proposed`}
          valueColor="text-accent"
          accentColor="bg-accent"
        />
        <SummaryCard
          label="Currently Blocked Flows"
          value={stats?.active_blocked_count ?? 0}
          subtext={`${stats?.proposed_active_count ?? 0} dry-run proposals active`}
          valueColor={(stats?.active_blocked_count ?? 0) > 0 ? 'text-status-threat' : 'text-status-normal'}
          accentColor="bg-status-normal"
        />
        <div className="bg-surface border border-surface-border rounded p-3.5 shadow-panel flex flex-col justify-between relative overflow-hidden">
          <div className={`absolute top-0 left-0 right-0 h-[2px] ${modeAccent}`} />
          <div>
            <span className="text-[11px] font-medium tracking-wide text-text-muted uppercase">
              Mitigation Status
            </span>
            <div className={`text-lg font-bold font-mono tracking-tight mt-1.5 ${modeColor}`}>
              {modeLabel}
            </div>
          </div>
          <div className="text-[11px] text-text-muted font-mono mt-2 truncate">
            {config
              ? `Conf ≥ ${(config.rf_confidence_threshold * 100).toFixed(0)}% · ${config.consecutive_windows} windows · ${config.block_duration_sec}s`
              : 'Loading policy...'}
          </div>
        </div>
      </div>

      {/* Controls Panel */}
      <div className="bg-surface border border-surface-border rounded p-4 shadow-panel space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-text-primary flex items-center gap-2">
              <ShieldCheck size={15} className="text-accent" />
              Mitigation Policy & Enforcement Controls
            </h2>
            <p className="text-[11px] text-text-muted mt-0.5">
              Mitigation enforces 5-tuple OpenFlow drop rules only after consecutive high-confidence Random Forest attack windows.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {/* Enable / Disable Toggle */}
            <button
              onClick={handleToggleEnabled}
              disabled={!config || isUpdating}
              className={`h-8 px-3 rounded border text-xs font-mono font-medium flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 ${
                config?.mitigation_enabled
                  ? 'bg-status-normal-subtle text-status-normal border-status-normal-border hover:bg-status-normal/20'
                  : 'bg-surface-subtle text-text-secondary border-surface-border hover:text-text-primary'
              }`}
            >
              <Power size={13} />
              <span>
                {config?.mitigation_enabled ? 'Auto-Mitigation: ON' : 'Auto-Mitigation: OFF'}
              </span>
            </button>

            {/* Dry-Run vs Active Switcher */}
            <div className="flex items-center bg-surface-subtle border border-surface-border rounded p-0.5">
              <button
                onClick={handleSwitchToDryRun}
                disabled={!config || isUpdating || config.dry_run}
                className={`h-7 px-3 rounded text-xs font-mono font-medium transition-colors cursor-pointer disabled:cursor-default ${
                  config?.dry_run
                    ? 'bg-status-anomaly-subtle text-status-anomaly border border-status-anomaly-border'
                    : 'text-text-muted hover:text-text-primary'
                }`}
              >
                Dry-Run Mode
              </button>
              <button
                onClick={() => setShowActiveWarning(true)}
                disabled={!config || isUpdating || !config.dry_run}
                className={`h-7 px-3 rounded text-xs font-mono font-medium transition-colors cursor-pointer disabled:cursor-default ${
                  config && !config.dry_run
                    ? 'bg-status-threat-subtle text-status-threat border border-status-threat-border'
                    : 'text-text-muted hover:text-status-threat'
                }`}
              >
                Active Blocking
              </button>
            </div>
          </div>
        </div>

        {/* Explicit Warning Confirmation Panel before Enabling Active Blocking */}
        {showActiveWarning && (
          <div className="bg-surface-subtle border border-status-threat-border rounded p-4 space-y-3">
            <div className="flex items-start gap-3">
              <div className="p-2 rounded bg-status-threat-subtle text-status-threat border border-status-threat-border shrink-0">
                <AlertTriangle size={18} />
              </div>
              <div className="space-y-1">
                <h3 className="text-xs font-semibold text-status-threat uppercase tracking-wider">
                  Warning: Confirm Switch to Active OpenFlow Blocking
                </h3>
                <p className="text-xs text-text-secondary leading-relaxed">
                  Disabling Dry-Run Mode allows the Ryu SDN controller to install high-priority OpenFlow DROP rules on connected Open vSwitch switches. Matching 5-tuple traffic will be actively dropped in the data plane until expiration ({config?.block_duration_sec ?? 60}s) or manual unblock.
                </p>
              </div>
            </div>
            <div className="flex items-center justify-end gap-2">
              <button
                onClick={() => setShowActiveWarning(false)}
                className="h-7 px-3 rounded bg-surface border border-surface-border text-xs font-mono text-text-secondary hover:text-text-primary cursor-pointer"
              >
                Cancel (Keep Dry-Run)
              </button>
              <button
                onClick={handleConfirmActiveMode}
                disabled={isUpdating}
                className="h-7 px-3 rounded bg-status-threat-subtle border border-status-threat-border text-xs font-mono font-semibold text-status-threat hover:bg-status-threat/25 cursor-pointer"
              >
                Confirm Active Blocking
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Currently Blocked / Proposed Flows Table */}
      <div className="bg-surface border border-surface-border rounded shadow-panel overflow-hidden">
        <div className="px-4 py-3 border-b border-surface-border flex items-center justify-between">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-text-primary flex items-center gap-2">
              <Lock size={13} className="text-status-threat" />
              Currently Blocked &amp; Proposed Flows
            </h2>
            <p className="text-[11px] text-text-muted mt-0.5">
              Active OpenFlow 5-tuple mitigations and dry-run proposals awaiting expiration or manual unblock
            </p>
          </div>
          <span className="text-[11px] font-mono text-text-muted">
            {blockedFlows.length} active
          </span>
        </div>

        {blockedFlows.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="bg-surface-subtle border-b border-surface-border text-text-muted font-mono uppercase text-[10px]">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Source IP</th>
                  <th className="px-3 py-2.5 font-medium">Destination IP</th>
                  <th className="px-3 py-2.5 font-medium">Protocol / Ports</th>
                  <th className="px-3 py-2.5 font-medium">Attack Type</th>
                  <th className="px-3 py-2.5 font-medium">Confidence</th>
                  <th className="px-3 py-2.5 font-medium">Result</th>
                  <th className="px-3 py-2.5 font-medium">Expires</th>
                  <th className="px-4 py-2.5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-surface-border/60">
                {blockedFlows.map(flow => (
                  <tr key={flow.id} className="hover:bg-surface-hover/70 transition-colors">
                    <td className="px-4 py-2.5 font-mono text-[11px] text-text-primary whitespace-nowrap">
                      {flow.src_ip}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-text-primary whitespace-nowrap">
                      {flow.dst_ip}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                      {flow.protocol_name} ({flow.src_port} &rarr; {flow.dst_port})
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border text-status-threat bg-status-threat-subtle border-status-threat-border">
                        {flow.attack_type}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-text-secondary tabular-nums whitespace-nowrap">
                      {(flow.rf_confidence * 100).toFixed(1)}%
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <ResultBadge result={flow.status} />
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-text-muted whitespace-nowrap">
                      {formatTimestamp(flow.expires_at)}
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <button
                        onClick={() => handleUnblock(flow.id)}
                        disabled={unblockingId === flow.id || flow.unblock_requested}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-surface-subtle border border-surface-border text-[11px] font-mono text-text-primary hover:border-accent hover:text-accent disabled:opacity-50 cursor-pointer transition-colors"
                      >
                        <Unlock size={11} />
                        <span>
                          {flow.unblock_requested
                            ? 'Pending Removal'
                            : unblockingId === flow.id
                              ? 'Unblocking...'
                              : 'Unblock'}
                        </span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-8 text-center text-text-muted text-xs flex flex-col items-center gap-1.5">
            <CheckCircle2 size={20} className="text-status-normal" />
            <span>No flows are currently blocked or proposed for blocking.</span>
          </div>
        )}
      </div>

      {/* Mitigation History Table */}
      <div className="bg-surface border border-surface-border rounded shadow-panel overflow-hidden">
        <div className="px-4 py-3 border-b border-surface-border flex items-center justify-between">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-text-primary">
              Mitigation Decision &amp; Action History
            </h2>
            <p className="text-[11px] text-text-muted mt-0.5">
              Chronological audit log of proposed, blocked, failed, and unblocked 5-tuple flow rules
            </p>
          </div>
          <span className="text-[11px] font-mono text-text-muted">
            {history.length} records
          </span>
        </div>

        {history.length > 0 ? (
          <div className="overflow-x-auto max-h-[380px]">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="bg-surface-subtle sticky top-0 border-b border-surface-border text-text-muted font-mono uppercase text-[10px] z-10">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Timestamp</th>
                  <th className="px-3 py-2.5 font-medium">Source IP</th>
                  <th className="px-3 py-2.5 font-medium">Destination IP</th>
                  <th className="px-3 py-2.5 font-medium">Flow</th>
                  <th className="px-3 py-2.5 font-medium">Attack Type</th>
                  <th className="px-3 py-2.5 font-medium">Mode</th>
                  <th className="px-3 py-2.5 font-medium">Result</th>
                  <th className="px-4 py-2.5 font-medium">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-surface-border/60">
                {history.map(item => (
                  <tr key={item.id} className="hover:bg-surface-hover/70 transition-colors">
                    <td className="px-4 py-2.5 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                      {formatTimestamp(item.timestamp)}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-text-primary whitespace-nowrap">
                      {item.src_ip}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-text-primary whitespace-nowrap">
                      {item.dst_ip}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-text-muted whitespace-nowrap">
                      {item.protocol_name} {item.src_port}&rarr;{item.dst_port}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border text-status-threat bg-status-threat-subtle border-status-threat-border">
                        {item.attack_type}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[10px] text-text-muted uppercase whitespace-nowrap">
                      {item.mode === 'dry_run' ? 'DRY-RUN' : 'ACTIVE'}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <ResultBadge result={item.result} />
                    </td>
                    <td className="px-4 py-2.5 text-[11px] text-text-muted max-w-xs truncate" title={item.reason}>
                      {item.reason}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-10 text-center text-text-muted text-xs flex flex-col items-center gap-1.5">
            <ShieldOff size={20} className="text-text-dim" />
            <span>No mitigation decisions logged yet.</span>
          </div>
        )}
      </div>
    </div>
  );
};

const SummaryCard = ({
  label,
  value,
  subtext,
  valueColor = 'text-text-primary',
  accentColor,
}: {
  label: string;
  value: number;
  subtext: string;
  valueColor?: string;
  accentColor: string;
}) => (
  <div className="bg-surface border border-surface-border rounded p-3.5 shadow-panel flex flex-col justify-between relative overflow-hidden">
    <div className={`absolute top-0 left-0 right-0 h-[2px] ${accentColor}`} />
    <div>
      <span className="text-[11px] font-medium tracking-wide text-text-muted uppercase">
        {label}
      </span>
      <div className={`text-2xl font-bold font-mono tracking-tight tabular-nums mt-1 ${valueColor}`}>
        {value.toLocaleString()}
      </div>
    </div>
    <div className="text-[11px] text-text-muted font-mono mt-2 truncate">
      {subtext}
    </div>
  </div>
);

const ResultBadge = ({ result }: { result: string }) => {
  if (result === 'Blocked') {
    return (
      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border text-status-normal bg-status-normal-subtle border-status-normal-border">
        Blocked
      </span>
    );
  }
  if (result === 'Proposed') {
    return (
      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border text-status-anomaly bg-status-anomaly-subtle border-status-anomaly-border">
        Proposed
      </span>
    );
  }
  if (result === 'Failed') {
    return (
      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border text-status-threat bg-status-threat-subtle border-status-threat-border">
        Failed
      </span>
    );
  }
  return (
    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border text-status-simulated bg-status-simulated-subtle border-status-simulated-border">
      {result || 'Unblocked'}
    </span>
  );
};

export default Mitigation;
