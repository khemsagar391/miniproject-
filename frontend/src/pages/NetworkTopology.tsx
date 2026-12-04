import React from 'react';
import { Server, Monitor, Shield } from 'lucide-react';

const NetworkTopology: React.FC = () => {
  return (
    <div className="space-y-5">

      {/* Topology Context Banner */}
      <div className="bg-surface border border-surface-border rounded p-4 shadow-panel flex items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-status-normal-subtle text-status-normal border border-status-normal-border font-medium uppercase tracking-wider">
              Live Mininet Topology
            </span>

            <span className="text-xs text-text-muted">
              Phase 1 · Active SDN Environment
            </span>
          </div>

          <p className="text-xs text-text-muted mt-1 max-w-2xl">
            Illustrative diagram of the Mininet emulation environment (static, not live controller data)
            connected to the RouteSense Ryu SDN controller through OpenFlow 1.3.
          </p>
        </div>

        <div className="hidden sm:block text-right font-mono text-[11px] text-text-muted shrink-0">
          <div>
            Switch:{' '}
            <span className="text-text-primary">
              OpenFlow 1.3
            </span>
          </div>

          <div>
            Network:{' '}
            <span className="text-text-primary">
              Mininet
            </span>
          </div>

          <div>
            Hosts:{' '}
            <span className="text-text-primary">
              2
            </span>
          </div>
        </div>
      </div>


      {/* Main Diagram Canvas */}
      <div className="bg-surface border border-surface-border rounded p-8 shadow-panel flex flex-col items-center justify-center min-h-[460px] relative overflow-hidden">

        {/* Blueprint grid */}
        <div
          className="absolute inset-0 opacity-[0.03] pointer-events-none"
          style={{
            backgroundImage:
              'radial-gradient(#e6edf5 1px, transparent 1px)',
            backgroundSize: '24px 24px'
          }}
        />

        <div className="w-full max-w-2xl relative z-10 flex flex-col items-center">

          {/* Ryu Controller */}
          <div className="flex flex-col items-center">

            <div className="px-5 py-3 rounded bg-surface-subtle border border-accent-border shadow-md flex items-center gap-3">

              <div className="p-1.5 rounded bg-accent-subtle text-accent border border-accent/20">
                <Shield size={18} />
              </div>

              <div>
                <div className="text-xs font-semibold text-text-primary">
                  Ryu SDN Controller
                </div>

                <div className="font-mono text-[10px] text-text-muted">
                  OpenFlow Controller
                </div>

                <div className="font-mono text-[9px] text-text-dim mt-0.5">
                  127.0.0.1:6653
                </div>
              </div>

            </div>

            <span className="font-mono text-[9px] text-accent mt-1 tracking-wider uppercase">
              Control Plane
            </span>

          </div>


          {/* Controller → Switch */}
          <div className="flex flex-col items-center my-2">

            <div className="w-px h-8 border-l border-dashed border-accent/40" />

            <div className="font-mono text-[9px] text-text-muted bg-surface px-2 py-0.5 rounded border border-surface-border">
              OpenFlow 1.3 · Flow Stats
            </div>

            <div className="w-px h-8 border-l border-dashed border-accent/40" />

          </div>


          {/* Open vSwitch */}
          <div className="flex flex-col items-center">

            <div className="px-7 py-3.5 rounded bg-surface-active border border-surface-border-active shadow-md flex items-center gap-3.5">

              <div className="p-2 rounded bg-surface border border-surface-border text-text-primary">
                <Server size={22} />
              </div>

              <div>

                <div className="text-xs font-semibold text-text-primary flex items-center gap-2">

                  <span>
                    Open vSwitch (s1)
                  </span>

                  <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-surface-subtle text-text-secondary border border-surface-border">
                    DPID: 0001
                  </span>

                </div>

                <div className="font-mono text-[10px] text-text-muted mt-0.5">
                  Flow Table 0 · Statistics Collector
                </div>

              </div>

            </div>

            <span className="font-mono text-[9px] text-text-muted mt-1 tracking-wider uppercase">
              Data Plane
            </span>

          </div>


          {/* Switch → Hosts connector */}
          <div className="w-full flex justify-center items-center my-3">
            <div className="w-px h-8 bg-surface-border" />
          </div>


          {/* Host connection lines */}
          <div className="w-full relative h-10">

            <svg
              className="w-full h-full"
              preserveAspectRatio="none"
              viewBox="0 0 600 40"
            >

              {/* Left branch */}
              <path
                d="M 300 0 L 300 15 L 150 15 L 150 40"
                stroke="#39414B"
                strokeWidth="1.5"
                fill="none"
              />

              {/* Right branch */}
              <path
                d="M 300 0 L 300 15 L 450 15 L 450 40"
                stroke="#39414B"
                strokeWidth="1.5"
                fill="none"
              />

            </svg>

          </div>


          {/* Actual Mininet Hosts */}
          <div className="w-full grid grid-cols-2 gap-8 pt-1">

            {/* h1 */}
            <div className="bg-surface-subtle border border-surface-border rounded p-4 flex flex-col items-center text-center">

              <div className="p-1.5 rounded bg-surface border border-surface-border text-text-secondary mb-1.5">
                <Monitor size={16} />
              </div>

              <div className="text-xs font-semibold text-text-primary font-mono">
                h1
              </div>

              <div className="text-[10px] font-mono text-text-muted">
                10.0.0.1
              </div>

              <div className="text-[9px] font-mono text-text-dim mt-1">
                Switch Port 1
              </div>

              <div className="text-[9px] font-mono text-status-normal mt-1">
                Traffic Source
              </div>

            </div>


            {/* h2 */}
            <div className="bg-surface-subtle border border-surface-border rounded p-4 flex flex-col items-center text-center">

              <div className="p-1.5 rounded bg-surface border border-surface-border text-text-secondary mb-1.5">
                <Monitor size={16} />
              </div>

              <div className="text-xs font-semibold text-text-primary font-mono">
                h2
              </div>

              <div className="text-[10px] font-mono text-text-muted">
                10.0.0.2
              </div>

              <div className="text-[9px] font-mono text-text-dim mt-1">
                Switch Port 2
              </div>

              <div className="text-[9px] font-mono text-status-anomaly mt-1">
                Traffic Target
              </div>

            </div>

          </div>

        </div>
      </div>


      {/* Pipeline Explanation */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">

        {/* Flow Stats */}
        <div className="bg-surface border border-surface-border rounded p-3.5 shadow-panel">

          <div className="font-semibold text-text-primary mb-1 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-accent" />
            1. Flow Stats Polling
          </div>

          <p className="text-[11px] text-text-muted leading-relaxed">
            The Ryu controller periodically requests OpenFlow statistics
            from Open vSwitch s1 and reads packet count, byte count,
            and flow duration.
          </p>

        </div>


        {/* Feature Extraction */}
        <div className="bg-surface border border-surface-border rounded p-3.5 shadow-panel">

          <div className="font-semibold text-text-primary mb-1 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-status-anomaly" />
            2. Feature Extraction
          </div>

          <p className="text-[11px] text-text-muted leading-relaxed">
            Raw flow counters are converted into the six RouteSense
            ML features: packets, bytes, duration, packets/sec,
            bytes/sec, and average packet size.
          </p>

        </div>


        {/* ML Detection */}
        <div className="bg-surface border border-surface-border rounded p-3.5 shadow-panel">

          <div className="font-semibold text-text-primary mb-1 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-status-normal" />
            3. Real-Time Inference
          </div>

          <p className="text-[11px] text-text-muted leading-relaxed">
            Random Forest identifies known attack patterns while
            Isolation Forest detects anomalous traffic. Results are
            stored in SQLite for dashboard analysis.
          </p>

        </div>

      </div>

    </div>
  );
};

export default NetworkTopology;
