import { useEffect, useRef, useState } from 'react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend
} from 'recharts';
import {
  Wifi, Bluetooth, Activity, FileDown, Bot, Check, Ban, Radar, Lock
} from 'lucide-react';
import { AnimatePresence, MotionConfig, motion } from 'framer-motion';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { faShieldHalved, faRobot, faFileArrowDown, faVolumeHigh, faVolumeXmark } from '@fortawesome/free-solid-svg-icons';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';
const WS_URL = import.meta.env.VITE_WS_URL || 'ws://localhost:8000/ws/telemetry';
const API_TOKEN = import.meta.env.VITE_API_TOKEN || '';

function authHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  if (API_TOKEN) headers.Authorization = `Bearer ${API_TOKEN}`;
  return headers;
}

function sanitizeLabel(val: unknown, maxLen = 64): string {
  if (typeof val !== 'string' && typeof val !== 'number' && typeof val !== 'boolean') {
    return '';
  }
  return String(val)
    .replace(/[\u0000-\u001F\u007F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '')
    .slice(0, maxLen);
}

function hashMacAngle(mac: string): number {
  let h = 0;
  for (let i = 0; i < mac.length; i += 1) {
    h = (h * 31 + (mac.codePointAt(i) ?? 0)) >>> 0;
  }
  return ((h % 360) * Math.PI) / 180;
}

const SEVERITY_COLORS: Record<AlertItem['severity'], string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#0284c7',
};

const TRUST_COLORS: Record<DeviceItem['trust'], string> = {
  TRUSTED: '#22c55e',
  BLOCKED: '#ef4444',
  UNKNOWN: '#eab308',
};

const FILTER_LABELS: Record<'ALL' | 'WIFI' | 'BT' | 'UNKNOWN' | 'BLOCKED', string> = {
  ALL: 'All',
  WIFI: 'Wi-Fi',
  BT: 'Bluetooth',
  UNKNOWN: 'Unknown',
  BLOCKED: 'Blocked',
};

function getRadarDotColor(trust: DeviceItem['trust'], dist: number): string {
  if (trust === 'TRUSTED') return '#22c55e';
  if (dist < 2.0) return '#ef4444';
  return '#0284c7';
}

function getTrendColor(trend: string): string {
  if (trend === 'Approaching') return '#f97316';
  if (trend === 'Moving Away') return '#0284c7';
  return '#475569';
}

function matchesDeviceFilter(d: DeviceItem, deviceFilter: string, searchQuery: string): boolean {
  if (deviceFilter === 'WIFI' && d.protocol !== 'Wi-Fi' && d.protocol !== 'Wi-Fi Client') return false;
  if (deviceFilter === 'BT' && d.protocol !== 'Bluetooth') return false;
  if (deviceFilter === 'UNKNOWN' && d.trust !== 'UNKNOWN') return false;
  if (deviceFilter === 'BLOCKED' && d.trust !== 'BLOCKED') return false;
  if (!searchQuery.trim()) return true;
  const q = searchQuery.toLowerCase();
  return (
    d.mac.toLowerCase().includes(q) ||
    d.name.toLowerCase().includes(q) ||
    (d.vendor || '').toLowerCase().includes(q)
  );
}

interface AlertItem {
  id: string;
  timestamp: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  mitre: string;
  source: string;
  title: string;
  detail: string;
  hash: string;
  acknowledged?: boolean;
}

interface DeviceItem {
  mac: string;
  protocol: 'Wi-Fi' | 'Wi-Fi Client' | 'Bluetooth';
  name: string;
  vendor?: string;
  channel?: number;
  rssi: number;
  distance: number;
  trend?: string;
  trust: 'TRUSTED' | 'BLOCKED' | 'UNKNOWN';
  security?: string;
}

interface SpectrumPoint {
  channel: string;
  wifiCongestion: number;
  btActivity: number;
}

interface TelemetryState {
  riskScore: number;
  hardware?: {
    bt_online: boolean;
    wifi_online: boolean;
    mon_online?: boolean;
    bt_iface?: string;
    wifi_iface?: string;
    mon_iface?: string;
  };
  alerts: AlertItem[];
  spectrum: SpectrumPoint[];
  devices: DeviceItem[];
  analytics?: {
    graph?: { nodes: number; edges: number; associations_count?: number };
    clusters?: { private_mac_count: number; estimated_physical_clusters: number };
    activeChannel?: number;
  };
}

interface PurpleCycleResult {
  telemetry_summary: string;
  red_plan: string;
  blue_defense: string;
  purple_report: {
    red_team_hypothesis?: string;
    blue_team_verdict?: string;
    detection_coverage_pct?: number;
    hardening_command?: string;
  };
}

const INITIAL_STATE: TelemetryState = {
  riskScore: 0,
  hardware: { bt_online: false, wifi_online: false, mon_online: false },
  alerts: [],
  spectrum: Array.from({ length: 14 }, (_, i) => ({
    channel: `Ch ${i + 1}`,
    wifiCongestion: 0,
    btActivity: 0
  })),
  devices: []
};

function playSocChime() {
  try {
    const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(880, ctx.currentTime);
    osc.frequency.setValueAtTime(1174.66, ctx.currentTime + 0.14);
    gain.gain.setValueAtTime(0.12, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.onended = () => {
      void ctx.close().catch(() => { });
    };
    osc.start();
    osc.stop(ctx.currentTime + 0.35);
  } catch {
    // Ignore autoplay restrictions before first click
  }
}

interface CopilotDrawerProps {
  closeRef: React.RefObject<HTMLButtonElement | null>;
  loadingAi: boolean;
  copilotReply: string;
  copilotPrompt: string;
  runningCycle: boolean;
  onClose: () => void;
  onPromptChange: (val: string) => void;
  onSubmitQuestion: (q: string) => void;
  onRunCycle: () => void;
}

function CopilotDrawer({
  closeRef, loadingAi, copilotReply, copilotPrompt, runningCycle,
  onClose, onPromptChange, onSubmitQuestion, onRunCycle,
}: Readonly<CopilotDrawerProps>) {
  return (
    <dialog open id="copilot-drawer" className="copilot-drawer" aria-labelledby="copilot-title">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
        <h2 id="copilot-title" style={{ margin: 0, display: 'flex', alignItems: 'center', gap: '6px', color: '#0284c7', fontSize: '0.95rem' }}>
          <Bot size={16} aria-hidden="true" /> Security Assistant
        </h2>
        <button
          ref={closeRef}
          type="button"
          aria-label="Close Security Assistant"
          onClick={onClose}
          style={{ background: 'none', border: 'none', color: '#475569', cursor: 'pointer', minWidth: 36, minHeight: 36 }}
        >
          <span aria-hidden="true">✕</span>
        </button>
      </div>
      <div
        role="status"
        aria-live="polite"
        aria-busy={loadingAi}
        style={{ background: '#faf7f2', padding: '10px', borderRadius: '8px', fontSize: '0.82rem', minHeight: '95px', maxHeight: '190px', overflowY: 'auto', marginBottom: '10px', lineHeight: 1.45, whiteSpace: 'pre-line' }}
      >
        {loadingAi ? 'Analyzing...' : copilotReply}
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!loadingAi && copilotPrompt.trim()) {
            onSubmitQuestion(copilotPrompt.trim());
          }
        }}
        style={{ display: 'flex', gap: '6px', marginBottom: '8px' }}
      >
        <input
          type="text"
          aria-label="Ask a security question"
          value={copilotPrompt}
          onChange={(e) => onPromptChange(e.target.value)}
          placeholder="Ask a security question..."
          style={{ flex: 1, minWidth: 0, background: '#faf7f2', border: '1px solid #d6cfc2', borderRadius: '6px', padding: '7px', color: '#1e293b', fontSize: '0.8rem' }}
        />
        <button
          type="submit"
          disabled={loadingAi || !copilotPrompt.trim()}
          style={{ background: '#2563eb', color: '#fff', border: 'none', borderRadius: '6px', padding: '7px 12px', cursor: loadingAi || !copilotPrompt.trim() ? 'not-allowed' : 'pointer', fontSize: '0.8rem', opacity: loadingAi || !copilotPrompt.trim() ? 0.6 : 1 }}
        >
          Send
        </button>
      </form>
      <motion.button {...BTN_MOTION}
        type="button"
        onClick={onRunCycle}
        disabled={runningCycle}
        style={{ width: '100%', background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '6px', padding: '7px 12px', cursor: runningCycle ? 'not-allowed' : 'pointer', fontSize: '0.78rem', fontWeight: 600, opacity: runningCycle ? 0.6 : 1 }}
      >
        {runningCycle ? 'Analyzing...' : 'Run Security Analysis'}
      </motion.button>
    </dialog>
  );
}

interface PurpleTestingDrawerProps {
  closeRef: React.RefObject<HTMLButtonElement | null>;
  devices: DeviceItem[];
  devicePickerOpen: boolean;
  selectedMac: string;
  selectedTest: string;
  authorizedOwner: boolean;
  runningTest: boolean;
  drawerTestResult: string;
  onClose: () => void;
  onTogglePicker: () => void;
  onSelectMac: (mac: string) => void;
  onSelectTest: (testId: string) => void;
  onToggleAuthorized: (checked: boolean) => void;
  onExecute: () => void;
}

const VALIDATION_TESTS = [
  { id: 'PMF_RESILIENCE', label: 'PMF Resilience', sub: 'Wi-Fi 802.11w' },
  { id: 'HANDSHAKE_AUDIT', label: 'Handshake Audit', sub: '4s EAPOL Capture' },
  { id: 'BT_SDP_SURFACE', label: 'BT SDP Surface', sub: 'Bluetooth SDP' },
  { id: 'BT_L2CAP_AUDIT', label: 'BT L2CAP Audit', sub: 'L2CAP Ping' },
] as const;

function PurpleTestingDrawer({
  closeRef, devices, devicePickerOpen, selectedMac, selectedTest, authorizedOwner,
  runningTest, drawerTestResult, onClose, onTogglePicker, onSelectMac,
  onSelectTest, onToggleAuthorized, onExecute,
}: Readonly<PurpleTestingDrawerProps>) {
  const canExecute = !runningTest && Boolean(selectedMac.trim()) && authorizedOwner;
  return (
    <>
      <div className="purple-backdrop" aria-hidden="true" onClick={onClose} />
      <dialog open id="purple-drawer" className="purple-drawer" aria-modal="true" aria-labelledby="purple-title">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid #e5dfd3', paddingBottom: '12px' }}>
          <h2 id="purple-title" style={{ margin: 0, color: '#c4b5fd', fontSize: '1rem' }}>Authorized Device Testing</h2>
          <button
            ref={closeRef}
            type="button"
            aria-label="Close Authorized Device Testing"
            onClick={onClose}
            style={{ background: 'none', border: 'none', color: '#475569', cursor: 'pointer', fontSize: '1rem', minWidth: 36, minHeight: 36 }}
          >
            <span aria-hidden="true">✕</span>
          </button>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
          <span style={{ fontSize: '0.78rem', color: '#475569' }}>Target Device (from live scan)</span>
          <motion.button {...BTN_MOTION}
            type="button"
            aria-expanded={devicePickerOpen}
            onClick={onTogglePicker}
            style={{
              width: '100%', textAlign: 'left', background: '#faf7f2', color: '#1e293b',
              border: '1px solid #d6cfc2', borderRadius: '6px', padding: '8px 10px',
              fontSize: '0.8rem', cursor: 'pointer', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px',
            }}
          >
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {selectedMac ? `Selected: ${selectedMac}` : `-- Select from live scan (${devices.length}) --`}
            </span>
            <span aria-hidden="true" style={{ fontSize: '0.7rem', color: '#475569' }}>{devicePickerOpen ? '▲' : '▼'}</span>
          </motion.button>
          {devicePickerOpen && (
            <div
              role="listbox"
              aria-label="Live scanned devices"
              style={{ maxHeight: '140px', overflowY: 'auto', background: '#faf7f2', border: '1px solid #d6cfc2', borderRadius: '6px', display: 'flex', flexDirection: 'column' }}
            >
              {devices.length === 0 ? (
                <div style={{ padding: '8px 10px', fontSize: '0.76rem', color: '#475569' }}>
                  No live devices scanned yet — enter MAC below.
                </div>
              ) : devices.map((d) => (
                <button
                  key={`${d.protocol}-${d.mac}`}
                  type="button"
                  role="option"
                  aria-selected={selectedMac.toUpperCase() === d.mac.toUpperCase()}
                  onClick={() => {
                    onSelectMac(d.mac);
                    onTogglePicker();
                  }}
                  style={{
                    background: selectedMac.toUpperCase() === d.mac.toUpperCase() ? '#1e3a8a' : 'transparent',
                    color: '#1e293b', border: 'none', borderBottom: '1px solid #e5dfd3',
                    padding: '7px 10px', textAlign: 'left', fontSize: '0.76rem', cursor: 'pointer',
                    overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                  }}
                >
                  {d.protocol} | {d.mac} ({sanitizeLabel(d.name, 24)})
                </button>
              ))}
            </div>
          )}
        </div>

        <label style={{ fontSize: '0.78rem', color: '#475569', display: 'flex', flexDirection: 'column', gap: '4px' }}>
          <span>Target MAC Address</span>
          <input
            value={selectedMac}
            onChange={(e) => onSelectMac(e.target.value)}
            placeholder="AA:BB:CC:DD:EE:FF"
            style={{ width: '100%', background: '#faf7f2', color: '#1e293b', border: '1px solid #d6cfc2', borderRadius: '6px', padding: '8px', fontSize: '0.82rem', fontFamily: 'monospace', boxSizing: 'border-box' }}
          />
        </label>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
          <span style={{ fontSize: '0.78rem', color: '#475569' }}>Validation Test</span>
          <fieldset style={{ border: 'none', padding: 0, margin: 0, display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: '6px' }} aria-label="Validation Test">
            {VALIDATION_TESTS.map((t) => {
              const active = selectedTest === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onSelectTest(t.id)}
                  style={{
                    background: active ? '#4c1d95' : '#faf7f2',
                    color: active ? '#f8fafc' : '#334155',
                    border: `1px solid ${active ? '#8b5cf6' : '#d6cfc2'}`,
                    borderRadius: '6px', padding: '7px 8px', textAlign: 'left', cursor: 'pointer',
                  }}
                >
                  <div style={{ fontSize: '0.75rem', fontWeight: 600 }}>{t.label}</div>
                  <div style={{ fontSize: '0.68rem', color: active ? '#ddd6fe' : '#475569' }}>{t.sub}</div>
                </button>
              );
            })}
          </fieldset>
        </div>

        <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.78rem', color: '#334155', cursor: 'pointer' }}>
          <input type="checkbox" checked={authorizedOwner} onChange={(e) => onToggleAuthorized(e.target.checked)} />
          <span>I confirm this MAC belongs to my own authorized lab device.</span>
        </label>

        <button
          type="button"
          disabled={!canExecute}
          onClick={onExecute}
          style={{
            background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '8px',
            padding: '10px', cursor: canExecute ? 'pointer' : 'not-allowed',
            fontWeight: 600, fontSize: '0.84rem', opacity: canExecute ? 1 : 0.5,
          }}
        >
          {runningTest ? 'Executing...' : 'Execute Validation Test'}
        </button>

        <div
          role="status"
          aria-live="polite"
          style={{ flex: 1, minHeight: '120px', background: '#faf7f2', border: '1px solid #e5dfd3', borderRadius: '8px', padding: '10px', overflowY: 'auto', fontFamily: 'monospace', fontSize: '0.76rem', color: '#e9d5ff', whiteSpace: 'pre-wrap' }}
        >
          {drawerTestResult || 'Select a device and test above to view the results here.'}
        </div>
      </dialog>
    </>
  );
}

interface HeaderBarProps {
  live: boolean;
  hardware: TelemetryState['hardware'];
  soundEnabled: boolean;
  purpleDrawerOpen: boolean;
  copilotOpen: boolean;
  onToggleSound: () => void;
  onTogglePurple: () => void;
  onToggleCopilot: () => void;
  onDownload: (path: string, fallbackName: string) => void;
}

function HeaderBar({
  live, hardware, soundEnabled, purpleDrawerOpen, copilotOpen,
  onToggleSound, onTogglePurple, onToggleCopilot, onDownload,
}: Readonly<HeaderBarProps>) {
  return (
    <header style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '12px', borderBottom: '1px solid #e5dfd3', paddingBottom: '16px', marginBottom: '20px' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
        <FontAwesomeIcon icon={faShieldHalved} style={{ fontSize: '1.9rem', color: '#0284c7' }} aria-hidden="true" />
        <div>
          <h1 style={{ margin: 0, fontSize: '1.45rem', letterSpacing: '0.06em' }}>WIRELESS-X AI</h1>
          <span style={{ fontSize: '0.8rem', color: '#475569' }}>Wireless Threat Detection, Proximity Radar &amp; Security Audit Console</span>
        </div>
      </div>

      <div className="header-controls" style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
        <div className="header-status-row">
          <span role="status" aria-live="polite" style={{ background: '#f7f3eb', border: '1px solid #e5dfd3', padding: '7px 10px', borderRadius: '8px', fontSize: '0.78rem', display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <motion.span
              aria-hidden="true"
              animate={{ scale: [1, 1.35, 1], opacity: [1, 0.55, 1] }}
              transition={{ repeat: Infinity, duration: 1.8, ease: 'easeInOut' }}
              style={{ width: 8, height: 8, borderRadius: '50%', background: live ? '#22c55e' : '#eab308', display: 'inline-block' }}
            />
            {live ? 'Sensor Online' : 'Waiting for Sensor'}
          </span>

          {live && hardware && (
            <span className="header-hw-pill" style={{ background: '#f7f3eb', border: '1px solid #e5dfd3', padding: '7px 10px', borderRadius: '8px', fontSize: '0.75rem', color: '#475569', display: 'inline-flex', flexWrap: 'wrap', gap: '8px' }}>
              <span style={{ color: hardware.bt_online ? '#15803d' : '#b91c1c' }}>
                BT:{hardware.bt_iface || 'hci0'} ({hardware.bt_online ? 'up' : 'down'})
              </span>
              <span style={{ color: hardware.wifi_online ? '#15803d' : '#b91c1c' }}>
                WiFi:{hardware.wifi_iface || 'wlan1'} ({hardware.wifi_online ? 'up' : 'down'})
              </span>
              <span style={{ color: hardware.mon_online ? '#15803d' : '#eab308' }}>
                Mon:{hardware.mon_iface || 'wlan1mon'} ({hardware.mon_online ? 'up' : 'off'})
              </span>
            </span>
          )}
        </div>

        <div className="header-actions-grid">

          <motion.button {...BTN_MOTION}
            type="button"
            aria-pressed={soundEnabled}
            aria-label={soundEnabled ? 'Mute alert sounds' : 'Unmute alert sounds'}
            onClick={onToggleSound}
            style={{ background: '#e5dfd3', color: '#1e293b', border: '1px solid #d6cfc2', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem' }}
          >
            {soundEnabled ? <FontAwesomeIcon icon={faVolumeHigh} aria-hidden="true" /> : <FontAwesomeIcon icon={faVolumeXmark} aria-hidden="true" />}
            {soundEnabled ? 'Alerts Sound On' : 'Muted'}
          </motion.button>

          <motion.button {...BTN_MOTION}
            type="button"
            aria-expanded={purpleDrawerOpen}
            aria-controls="purple-drawer"
            onClick={onTogglePurple}
            style={{ background: '#7c3aed', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', fontWeight: 600, fontSize: '0.8rem' }}
          >
            Security Tests
          </motion.button>

          <motion.button {...BTN_MOTION}
            type="button"
            aria-expanded={copilotOpen}
            aria-controls="copilot-drawer"
            onClick={onToggleCopilot}
            style={{ background: '#1d4ed8', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, fontSize: '0.8rem' }}
          >
            <FontAwesomeIcon icon={faRobot} aria-hidden="true" /> Security Assistant
          </motion.button>

          <motion.button {...BTN_MOTION}
            type="button"
            onClick={() => onDownload('/api/capture/pcap', 'wireless_x_live.pcap')}
            style={{ background: '#0369a1', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem', fontWeight: 600 }}
          >
            <FileDown size={14} aria-hidden="true" /> Wi-Fi PCAP
          </motion.button>

          <motion.button {...BTN_MOTION}
            type="button"
            onClick={() => onDownload('/api/capture/btsnoop', 'wireless_x_bt.btsnoop')}
            style={{ background: '#0369a1', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem', fontWeight: 600 }}
          >
            <FileDown size={14} aria-hidden="true" /> BT Capture
          </motion.button>

          <motion.button {...BTN_MOTION}
            type="button"
            onClick={() => onDownload('/api/export/devices.csv', 'wireless_x_devices.csv')}
            style={{ background: '#e5dfd3', color: '#1e293b', border: '1px solid #d6cfc2', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem', fontWeight: 600 }}
          >
            <FileDown size={14} aria-hidden="true" /> Export CSV
          </motion.button>

          <motion.button {...BTN_MOTION}
            type="button"
            className="header-btn-full-mobile"
            onClick={() => onDownload('/api/report/pdf', 'WirelessX_Forensic_Report.pdf')}
            style={{ background: '#0f766e', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem', fontWeight: 600 }}
          >
            <FontAwesomeIcon icon={faFileArrowDown} aria-hidden="true" /> Export Report
          </motion.button>
        </div>
      </div>
    </header>
  );
}

const CARD_MOTION = {
  initial: { opacity: 0, y: 16, scale: 0.98 },
  animate: { opacity: 1, y: 0, scale: 1 },
  whileHover: { y: -4, scale: 1.02, boxShadow: '0 12px 28px rgba(15, 23, 42, 0.09)' },
  whileTap: { scale: 0.97 },
  transition: { type: 'spring' as const, stiffness: 360, damping: 22 },
};

const PANEL_MOTION = {
  initial: { opacity: 0, y: 16 },
  animate: { opacity: 1, y: 0 },
  whileHover: { boxShadow: '0 10px 26px rgba(15, 23, 42, 0.07)' },
  transition: { type: 'spring' as const, stiffness: 320, damping: 24 },
};

const BTN_MOTION = {
  whileHover: { y: -2, scale: 1.04 },
  whileTap: { scale: 0.93 },
  transition: { type: 'spring' as const, stiffness: 450, damping: 20 },
};

export default function App() {
  const [data, setData] = useState<TelemetryState>(INITIAL_STATE);
  const [live, setLive] = useState(false);
  const [soundEnabled, setSoundEnabled] = useState(true);
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [copilotPrompt, setCopilotPrompt] = useState('');
  const [copilotReply, setCopilotReply] = useState('Ask a question about any alert or wireless security issue below.');
  const [loadingAi, setLoadingAi] = useState(false);
  const [bannerMessage, setBannerMessage] = useState<string>('');
  const [drawerTestResult, setDrawerTestResult] = useState<string>('');
  const [purpleCycle, setPurpleCycle] = useState<PurpleCycleResult | null>(null);
  const [runningCycle, setRunningCycle] = useState(false);
  const [purpleDrawerOpen, setPurpleDrawerOpen] = useState(false);
  const [devicePickerOpen, setDevicePickerOpen] = useState(false);
  const [selectedMac, setSelectedMac] = useState<string>('');
  const [selectedTest, setSelectedTest] = useState<string>('PMF_RESILIENCE');
  const [authorizedOwner, setAuthorizedOwner] = useState<boolean>(false);
  const [runningTest, setRunningTest] = useState<boolean>(false);
  const [ledgerStatus, setLedgerStatus] = useState<{ ok: boolean; message: string } | null>(null);
  const [deviceFilter, setDeviceFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const lastAlertIdRef = useRef<string>('');
  const soundEnabledRef = useRef<boolean>(soundEnabled);
  const copilotAbortRef = useRef<AbortController | null>(null);
  const purpleCloseRef = useRef<HTMLButtonElement | null>(null);
  const copilotCloseRef = useRef<HTMLButtonElement | null>(null);
  const lastFocusedRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    soundEnabledRef.current = soundEnabled;
  }, [soundEnabled]);

  useEffect(() => {
    if (!purpleDrawerOpen && !copilotOpen) return;
    lastFocusedRef.current = document.activeElement as HTMLElement | null;
    if (purpleDrawerOpen) {
      purpleCloseRef.current?.focus();
    } else if (copilotOpen) {
      copilotCloseRef.current?.focus();
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (purpleDrawerOpen) setPurpleDrawerOpen(false);
        else if (copilotOpen) setCopilotOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      lastFocusedRef.current?.focus?.();
    };
  }, [purpleDrawerOpen, copilotOpen]);

  // WebSocket with automatic exponential backoff reconnect
  useEffect(() => {
    let ws: WebSocket | null = null;
    let retryMs = 1000;
    let timer: number | null = null;
    let unmounted = false;

    const scheduleReconnect = () => {
      if (unmounted) return;
      timer = window.setTimeout(connect, retryMs);
      retryMs = Math.min(retryMs * 2, 15000);
    };

    const connect = () => {
      if (unmounted) return;
      try {
        ws = new WebSocket(WS_URL);
      } catch {
        scheduleReconnect();
        return;
      }
      ws.onopen = () => {
        if (unmounted) return;
        if (API_TOKEN) {
          ws?.send(JSON.stringify({ type: 'auth', token: API_TOKEN }));
        }
        setLive(true);
        retryMs = 1000;
      };
      ws.onclose = () => {
        if (unmounted) return;
        setLive(false);
        scheduleReconnect();
      };
      ws.onmessage = (e) => {
        if (unmounted) return;
        try {
          const parsed = JSON.parse(e.data) as Partial<TelemetryState>;
          if (!parsed || !Array.isArray(parsed.devices) || !Array.isArray(parsed.alerts)) return;
          const nextState: TelemetryState = {
            riskScore: typeof parsed.riskScore === 'number' ? parsed.riskScore : 0,
            hardware: parsed.hardware || INITIAL_STATE.hardware,
            alerts: parsed.alerts,
            spectrum: Array.isArray(parsed.spectrum) ? parsed.spectrum : INITIAL_STATE.spectrum,
            devices: parsed.devices,
            analytics: parsed.analytics,
          };
          const newest = nextState.alerts[0];
          if (soundEnabledRef.current && newest && newest.id !== lastAlertIdRef.current && newest.severity === 'CRITICAL') {
            playSocChime();
          }
          if (newest) lastAlertIdRef.current = newest.id;
          setData(nextState);
        } catch {
          // Ignore malformed frame
        }
      };
    };

    connect();
    return () => {
      unmounted = true;
      if (timer !== null) window.clearTimeout(timer);
      if (ws) {
        ws.onopen = null;
        ws.onclose = null;
        ws.onmessage = null;
        ws.close();
      }
      copilotAbortRef.current?.abort();
    };
  }, []);

  const updateTrust = async (mac: string, status: 'TRUSTED' | 'BLOCKED') => {
    const prevTrust = data.devices.find((d) => d.mac === mac)?.trust;
    setData((prev) => ({
      ...prev,
      devices: prev.devices.map((d) => (d.mac === mac ? { ...d, trust: status } : d))
    }));
    try {
      const res = await fetch(`${API_BASE_URL}/api/devices/${encodeURIComponent(mac)}/trust`, {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ status })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
    } catch {
      if (prevTrust) {
        setData((prev) => ({
          ...prev,
          devices: prev.devices.map((d) => (d.mac === mac ? { ...d, trust: prevTrust } : d))
        }));
      }
      setBannerMessage(`Failed to update trust status for ${mac}.`);
    }
  };

  const ackAlert = async (alertId: string) => {
    const prevAck = data.alerts.find((a) => a.id === alertId)?.acknowledged;
    setData((prev) => ({
      ...prev,
      alerts: prev.alerts.map((a) => (a.id === alertId ? { ...a, acknowledged: true } : a))
    }));
    try {
      const res = await fetch(`${API_BASE_URL}/api/alerts/${encodeURIComponent(alertId)}/ack`, {
        method: 'POST',
        headers: authHeaders()
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
    } catch {
      setData((prev) => ({
        ...prev,
        alerts: prev.alerts.map((a) => (a.id === alertId ? { ...a, acknowledged: prevAck } : a))
      }));
      setBannerMessage(`Failed to acknowledge alert #${alertId}.`);
    }
  };

  const queryCopilot = async (contextText: string, questionText?: string) => {
    setPurpleDrawerOpen(false);
    setCopilotOpen(true);
    copilotAbortRef.current?.abort();
    const controller = new AbortController();
    copilotAbortRef.current = controller;
    setLoadingAi(true);
    try {
      const res = await fetch(`${API_BASE_URL}/api/copilot`, {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        signal: controller.signal,
        body: JSON.stringify({
          context: contextText,
          question: questionText || 'Explain this threat and give mitigation steps.'
        })
      });
      const json = await res.json().catch(() => null);
      if (copilotAbortRef.current !== controller) return;
      setCopilotReply(!res.ok ? (json?.detail || `Error querying Gemini API (HTTP ${res.status}).`) : (json?.reply || 'No reply received.'));
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') return;
      setCopilotReply('Backend unreachable. Start FastAPI backend to query Gemini API.');
    } finally {
      if (copilotAbortRef.current === controller) {
        setLoadingAi(false);
      }
    }
  };

  const runPurpleCycle = async () => {
    setRunningCycle(true);
    const deviceSummary = data.devices
      .slice(0, 20)
      .map((d) => `${d.protocol}:${sanitizeLabel(d.name, 32)}[${d.trust}]`)
      .join(', ');
    const summary = `Risk ${data.riskScore}/100, ${data.devices.length} devices (${deviceSummary}), ${data.alerts.length} alerts`;
    try {
      const res = await fetch(`${API_BASE_URL}/api/ai/purple-cycle`, {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ summary })
      });
      const json = await res.json().catch(() => null);
      if (!res.ok) {
        setBannerMessage(json?.detail || `Error running Gemini security analysis (HTTP ${res.status}).`);
      } else if (json) {
        setPurpleCycle(json as PurpleCycleResult);
      }
    } catch {
      setBannerMessage('Backend unreachable. Start FastAPI backend to run the security analysis.');
    } finally {
      setRunningCycle(false);
    }
  };

  const runPurpleTeamTest = async (dev: DeviceItem, testType: string) => {
    if (runningTest) return;
    const confirmed = window.confirm(
      `Confirm that ${dev.mac} (${sanitizeLabel(dev.name)}) is your own authorized device before running ${testType}.`
    );
    if (!confirmed) return;

    setRunningTest(true);
    setBannerMessage(`Executing ${testType} on ${dev.mac}...`);
    try {
      const res = await fetch(`${API_BASE_URL}/api/purpleteam/execute`, {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          test_type: testType,
          target_mac: dev.mac,
          channel: dev.channel || 6,
          authorized_owner: true
        })
      });
      const json = await res.json().catch(() => null);
      if (!res.ok) {
        setBannerMessage(`Test failed (HTTP ${res.status}): ${json?.detail || 'Execution rejected'}`);
      } else {
        setBannerMessage(JSON.stringify(json, null, 2));
      }
    } catch {
      setBannerMessage(`Backend unreachable. Start FastAPI backend to execute ${testType} on ${dev.mac}.`);
    } finally {
      setRunningTest(false);
    }
  };

  const verifyLedger = async () => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/ledger/verify`, { headers: authHeaders() });
      const json = await res.json().catch(() => null);
      if (!res.ok || !json) {
        setLedgerStatus({ ok: false, message: json?.detail || `Verification failed (HTTP ${res.status})` });
        return;
      }
      setLedgerStatus({
        ok: Boolean(json.valid),
        message: json.valid
          ? `Integrity verified (${json.checked} records)`
          : `Tamper detected at record #${json.broken_at_id}`
      });
    } catch {
      setLedgerStatus({ ok: false, message: 'Backend unreachable' });
    }
  };

  const downloadAuthenticatedFile = async (path: string, fallbackName: string) => {
    try {
      const res = await fetch(`${API_BASE_URL}${path}`, { headers: authHeaders() });
      if (!res.ok) {
        const err = await res.json().catch(() => null);
        setBannerMessage(err?.detail || `Download failed (HTTP ${res.status})`);
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = fallbackName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch {
      setBannerMessage('Backend unreachable during file download.');
    }
  };

  const sevColor = (s: AlertItem['severity']) => SEVERITY_COLORS[s];
  const trustColor = (t: DeviceItem['trust']) => TRUST_COLORS[t];

  const filteredDevices = data.devices.filter((d) => matchesDeviceFilter(d, deviceFilter, searchQuery));

  const wifiDeviceCount = data.devices.filter((d) => d.protocol === 'Wi-Fi' || d.protocol === 'Wi-Fi Client').length;
  const closeRadarCount = data.devices.filter((d) => Number.isFinite(d.distance) && d.distance < 2.0).length;

  return (
    <MotionConfig reducedMotion="user">
      <motion.div
        className="wsoc-container"
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.28 }}
      >
        {/* HEADER */}
        <HeaderBar
          live={live}
          hardware={data.hardware}
          soundEnabled={soundEnabled}
          purpleDrawerOpen={purpleDrawerOpen}
          copilotOpen={copilotOpen}
          onToggleSound={() => setSoundEnabled(!soundEnabled)}
          onTogglePurple={() => {
            setCopilotOpen(false);
            setPurpleDrawerOpen(!purpleDrawerOpen);
          }}
          onToggleCopilot={() => {
            setPurpleDrawerOpen(false);
            setCopilotOpen(!copilotOpen);
          }}
          onDownload={(path, fallbackName) => { void downloadAuthenticatedFile(path, fallbackName); }}
        />

        <main>
          {/* KPI STRIP */}
          <div className="kpi-grid">
            <motion.div {...CARD_MOTION} style={{ background: '#fffdf9', padding: '16px', borderRadius: '10px', border: '1px solid #e5dfd3' }}>
              <div style={{ color: '#475569', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between' }}>
                <span>Risk Score</span> <Activity size={16} color="#ef4444" aria-hidden="true" />
              </div>
              <div style={{ fontSize: '1.9rem', fontWeight: 700, color: data.riskScore > 60 ? '#ef4444' : '#22c55e', marginTop: '6px' }}>
                {data.riskScore} / 100
              </div>
            </motion.div>

            <motion.div {...CARD_MOTION} style={{ background: '#fffdf9', padding: '16px', borderRadius: '10px', border: '1px solid #e5dfd3' }}>
              <div style={{ color: '#475569', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between' }}>
                <span>Bluetooth Devices</span> <Bluetooth size={16} color="#0284c7" aria-hidden="true" />
              </div>
              <div style={{ fontSize: '1.9rem', fontWeight: 700, marginTop: '6px' }}>
                {data.devices.filter((d) => d.protocol === 'Bluetooth').length}
              </div>
            </motion.div>

            <motion.div {...CARD_MOTION} style={{ background: '#fffdf9', padding: '16px', borderRadius: '10px', border: '1px solid #e5dfd3' }}>
              <div style={{ color: '#475569', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between' }}>
                <span>Wi-Fi Devices &amp; APs</span> <Wifi size={16} color="#22c55e" aria-hidden="true" />
              </div>
              <div style={{ fontSize: '1.9rem', fontWeight: 700, marginTop: '6px' }}>
                {wifiDeviceCount}
              </div>
              {data.analytics?.clusters && (
                <div style={{ fontSize: '0.72rem', color: '#475569', marginTop: '4px' }}>
                  DBSCAN clusters: {data.analytics.clusters.estimated_physical_clusters} ({data.analytics.clusters.private_mac_count} private MACs)
                </div>
              )}
            </motion.div>

            <motion.div {...CARD_MOTION} style={{ background: '#fffdf9', padding: '16px', borderRadius: '10px', border: '1px solid #e5dfd3' }}>
              <div style={{ color: '#475569', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span>Audit Log</span>
                <motion.button {...BTN_MOTION}
                  type="button"
                  onClick={verifyLedger}
                  style={{ background: '#e5dfd3', color: '#0284c7', border: '1px solid #d6cfc2', borderRadius: '4px', padding: '5px 9px', fontSize: '0.72rem', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px' }}
                >
                  <Lock size={12} aria-hidden="true" /> Verify
                </motion.button>
              </div>
              <div style={{ fontSize: '1.05rem', fontWeight: 600, color: '#22c55e', marginTop: '14px' }}>
                {data.alerts.length} Verified {data.alerts.length === 1 ? 'Event' : 'Events'}
              </div>
              {ledgerStatus && (
                <div role="status" aria-live="polite" style={{ fontSize: '0.72rem', color: ledgerStatus.ok ? '#15803d' : '#b91c1c', marginTop: '4px' }}>
                  {ledgerStatus.message}
                </div>
              )}
            </motion.div>
          </div>

          {/* VISUALIZATION ROW */}
          <div className="viz-grid">
            {/* 2.4 & 5 GHz Spectrum Chart */}
            <motion.div {...PANEL_MOTION} style={{ background: '#fffdf9', padding: '16px', borderRadius: '10px', border: '1px solid #e5dfd3' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                <h2 style={{ margin: 0, fontSize: '0.95rem' }}>2.4 &amp; 5 GHz Channel Activity</h2>
                {data.analytics?.activeChannel !== undefined && data.analytics.activeChannel > 0 && (
                  <span style={{ fontSize: '0.72rem', color: '#475569' }}>Sniffing Ch {data.analytics.activeChannel}</span>
                )}
              </div>
              <div style={{ width: '100%', height: 250 }} aria-label="2.4 and 5 GHz wireless channel activity chart">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.spectrum} accessibilityLayer>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e5dfd3" />
                    <XAxis dataKey="channel" stroke="#475569" fontSize={11} interval="preserveStartEnd" minTickGap={14} />
                    <YAxis width="auto" stroke="#475569" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#fffdf9', borderColor: '#d6cfc2', color: '#1e293b', borderRadius: '8px' }} />
                    <Legend />
                    <Area type="monotone" dataKey="wifiCongestion" name="Wi-Fi Activity %" stroke="#a855f7" fill="#a855f7" fillOpacity={0.25} />
                    <Area type="monotone" dataKey="btActivity" name="Bluetooth Activity %" stroke="#0284c7" fill="#0284c7" fillOpacity={0.25} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </motion.div>

            {/* Spatial RSSI Proximity Radar */}
            <motion.div {...PANEL_MOTION} style={{ background: '#fffdf9', padding: '16px', borderRadius: '10px', border: '1px solid #e5dfd3', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
              <h2 style={{ margin: '0 0 8px 0', fontSize: '0.95rem', width: '100%', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <Radar size={16} color="#0284c7" aria-hidden="true" /> Nearby Device Radar
              </h2>
              <svg
                className="radar-svg"
                width="240"
                height="240"
                viewBox="0 0 240 240"
                role="img"
                aria-label={`Nearby device radar showing ${data.devices.length} devices, ${closeRadarCount} within 2 meters`}
              >
                <circle cx="120" cy="120" r="100" fill="none" stroke="#e5dfd3" strokeWidth="1" />
                <circle cx="120" cy="120" r="68" fill="none" stroke="#e5dfd3" strokeWidth="1" />
                <circle cx="120" cy="120" r="36" fill="rgba(239, 68, 68, 0.08)" stroke="#ef4444" strokeDasharray="4 3" strokeWidth="1.2" />
                <line x1="120" y1="15" x2="120" y2="225" stroke="#e5dfd3" strokeWidth="1" />
                <line x1="15" y1="120" x2="225" y2="120" stroke="#e5dfd3" strokeWidth="1" />
                <circle cx="120" cy="120" r="4" fill="#0284c7" />
                {data.devices.map((dev) => {
                  const angle = hashMacAngle(dev.mac);
                  const dist = Number.isFinite(dev.distance) ? Math.max(0, dev.distance) : 0;
                  const radius = Math.min(dist * 18, 98);
                  const x = 120 + radius * Math.cos(angle);
                  const y = 120 + radius * Math.sin(angle);
                  const dotColor = getRadarDotColor(dev.trust, dist);
                  const labelText = `${sanitizeLabel(dev.name)} (${dev.mac}) ~${dist}m`;
                  return (
                    <g key={`${dev.protocol}-${dev.mac}`}>
                      <circle cx={x} cy={y} r="5.5" fill={dotColor} stroke="#faf7f2" strokeWidth="1.5" tabIndex={0} role="img" aria-label={labelText}>
                        <title>{labelText}</title>
                      </circle>
                    </g>
                  );
                })}
              </svg>
              <span style={{ fontSize: '0.75rem', color: '#475569' }}>Inner red circle: within 2 meters</span>
              {data.analytics?.graph && (
                <span style={{ fontSize: '0.72rem', color: '#475569', marginTop: '4px' }}>
                  Graph: {data.analytics.graph.nodes} nodes, {data.analytics.graph.edges} links
                </span>
              )}
            </motion.div>

            {/* Security Alerts */}
            <motion.div {...PANEL_MOTION} style={{ background: '#fffdf9', padding: '16px', borderRadius: '10px', border: '1px solid #e5dfd3', display: 'flex', flexDirection: 'column' }}>
              <h2 style={{ margin: '0 0 12px 0', fontSize: '0.95rem' }}>Security Alerts</h2>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', maxHeight: '250px', overflowY: 'auto', flex: 1 }}>
                {data.alerts.length === 0 ? (
                  <div style={{ color: '#475569', fontSize: '0.82rem', padding: '12px 0' }}>
                    No security alerts recorded yet.
                  </div>
                ) : data.alerts.map((a) => (
                  <div
                    key={a.id}
                    style={{
                      background: '#faf7f2',
                      padding: '10px',
                      borderRadius: '8px',
                      borderLeft: `4px solid ${a.acknowledged ? '#d6cfc2' : sevColor(a.severity)}`,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem' }}>
                      <span style={{ color: sevColor(a.severity), fontWeight: 700 }}>
                        {a.severity} • {a.mitre} {a.acknowledged ? '(Acknowledged)' : ''}
                      </span>
                      <span style={{ color: '#475569' }}>{a.timestamp}</span>
                    </div>
                    <div style={{ fontWeight: 600, fontSize: '0.85rem', margin: '3px 0' }}>{sanitizeLabel(a.title, 120)}</div>
                    <div style={{ fontSize: '0.78rem', color: '#475569' }}>{sanitizeLabel(a.detail, 200)}</div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '6px', gap: '6px', flexWrap: 'wrap' }}>
                      <span style={{ fontSize: '0.68rem', fontFamily: 'monospace', color: '#475569' }}>SHA256: {a.hash}...</span>
                      <div style={{ display: 'flex', gap: '6px' }}>
                        {!a.acknowledged && (
                          <button
                            type="button"
                            aria-label={`Acknowledge ${sanitizeLabel(a.title, 40)}`}
                            onClick={() => ackAlert(a.id)}
                            style={{ background: '#e5dfd3', color: '#15803d', border: 'none', borderRadius: '4px', padding: '6px 10px', fontSize: '0.72rem', cursor: 'pointer' }}
                          >
                            Acknowledge
                          </button>
                        )}
                        <button
                          type="button"
                          aria-label={`Ask AI about ${sanitizeLabel(a.title, 40)}`}
                          onClick={() => queryCopilot(`${a.title} (${a.mitre}): ${a.detail}`, 'Explain this threat and give mitigation steps.')}
                          style={{ background: '#e5dfd3', color: '#0284c7', border: 'none', borderRadius: '4px', padding: '6px 10px', fontSize: '0.72rem', cursor: 'pointer' }}
                        >
                          Ask AI
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </motion.div>
          </div>

          {/* RESULT BANNER */}
          <AnimatePresence>
            {bannerMessage && (
              <motion.div
                role="status"
                aria-live="polite"
                initial={{ opacity: 0, y: -12, scale: 0.98 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: -12, scale: 0.98 }}
                transition={{ type: 'spring', stiffness: 380, damping: 26 }}
                style={{ background: '#f3e8ff', border: '1px solid #7c3aed', borderRadius: '10px', padding: '12px 16px', marginBottom: '20px', display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '12px' }}
              >
                <pre style={{ margin: 0, fontSize: '0.8rem', color: '#4c1d95', whiteSpace: 'pre-wrap', fontFamily: 'monospace', flex: 1, minWidth: 0 }}>
                  {bannerMessage}
                </pre>
                <button
                  type="button"
                  aria-label="Dismiss result"
                  onClick={() => setBannerMessage('')}
                  style={{ background: 'none', border: 'none', color: '#6d28d9', cursor: 'pointer', fontSize: '0.9rem', minWidth: 36, minHeight: 36 }}
                >
                  <span aria-hidden="true">✕</span>
                </button>
              </motion.div>
            )}
          </AnimatePresence>

          {/* AI SECURITY REVIEW PANEL */}
          <motion.div {...PANEL_MOTION} style={{ background: '#fffdf9', padding: '16px', borderRadius: '10px', border: '1px solid #e5dfd3', marginBottom: '20px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', gap: '8px', flexWrap: 'nowrap' }}>
              <h2 style={{ margin: 0, fontSize: '0.92rem', display: 'flex', alignItems: 'center', gap: '6px', whiteSpace: 'nowrap', minWidth: 0 }}>
                <Bot size={16} color="#a855f7" aria-hidden="true" style={{ flexShrink: 0 }} />
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>AI Security Review</span>
              </h2>
              <motion.button {...BTN_MOTION}
                type="button"
                onClick={runPurpleCycle}
                disabled={runningCycle}
                style={{
                  background: runningCycle ? '#4c1d95' : '#7c3aed',
                  color: '#f8fafc',
                  border: '1px solid #8b5cf6',
                  borderRadius: '8px',
                  padding: '6px 9px',
                  cursor: runningCycle ? 'not-allowed' : 'pointer',
                  fontWeight: 600,
                  fontSize: '0.73rem',
                  whiteSpace: 'nowrap',
                  flexShrink: 0,
                }}
              >
                {runningCycle ? 'Analyzing...' : 'Run Security Analysis'}
              </motion.button>
            </div>

            <div className="agents-grid">
              <div style={{ background: '#faf7f2', padding: '14px', borderRadius: '8px', borderTop: '3px solid #ef4444' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 700, color: '#ef4444', marginBottom: '6px' }}>Red Team Assessment</div>
                <div style={{ fontSize: '0.8rem', color: '#334155', whiteSpace: 'pre-line', lineHeight: 1.45 }}>
                  {purpleCycle ? purpleCycle.red_plan : 'Run a security analysis to identify the highest-risk weakness on your authorized devices.'}
                </div>
              </div>

              <div style={{ background: '#faf7f2', padding: '14px', borderRadius: '8px', borderTop: '3px solid #0284c7' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 700, color: '#0284c7', marginBottom: '6px' }}>Blue Team Recommendations</div>
                <div style={{ fontSize: '0.8rem', color: '#334155', whiteSpace: 'pre-line', lineHeight: 1.45 }}>
                  {purpleCycle ? purpleCycle.blue_defense : 'Provides practical router and Linux hardening steps based on the current scan.'}
                </div>
              </div>

              <div style={{ background: '#faf7f2', padding: '14px', borderRadius: '8px', borderTop: '3px solid #a855f7' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 700, color: '#a855f7', marginBottom: '6px' }}>
                  Overall Coverage {purpleCycle?.purple_report?.detection_coverage_pct != null ? `(${purpleCycle.purple_report.detection_coverage_pct}%)` : ''}
                </div>
                <div style={{ fontSize: '0.8rem', color: '#334155', whiteSpace: 'pre-line', lineHeight: 1.45 }}>
                  {purpleCycle?.purple_report?.hardening_command
                    ? `Recommended Command:\n${purpleCycle.purple_report.hardening_command}`
                    : 'Summarizes detection coverage and lists the top hardening command.'}
                </div>
              </div>
            </div>
          </motion.div>

          {/* DETECTED WIRELESS DEVICES TABLE */}
          <motion.div {...PANEL_MOTION} style={{ background: '#fffdf9', padding: '16px', borderRadius: '10px', border: '1px solid #e5dfd3' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', flexWrap: 'wrap', gap: '10px' }}>
              <h2 style={{ margin: 0, fontSize: '1rem' }}>Detected Wireless Devices</h2>
              <div className="devices-toolbar">
                <input
                  type="search"
                  aria-label="Search devices by MAC, SSID, or vendor"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search MAC, SSID, or vendor..."
                  className="devices-search"
                />
                <fieldset className="devices-filters" aria-label="Filter devices" style={{ border: 'none', padding: 0, margin: 0 }}>
                  {(['ALL', 'WIFI', 'BT', 'UNKNOWN', 'BLOCKED'] as const).map((f) => (
                    <motion.button
                      key={f}
                      type="button"
                      {...BTN_MOTION}
                      onPointerDown={(e) => e.stopPropagation()}
                      aria-pressed={deviceFilter === f}
                      onClick={() => setDeviceFilter(f)}
                      style={{
                        background: deviceFilter === f ? '#2563eb' : '#e5dfd3',
                        color: deviceFilter === f ? '#ffffff' : '#1e293b',
                        border: '1px solid #d6cfc2',
                        borderRadius: '6px',
                        padding: '5px 8px',
                        cursor: 'pointer',
                        fontSize: '0.73rem',
                        fontWeight: 600,
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {FILTER_LABELS[f]}
                    </motion.button>
                  ))}
                </fieldset>
              </div>
            </div>

              <div className="devices-desktop-table" style={{ overflowX: 'auto' }}>
                <table aria-label="Detected wireless devices" style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.84rem' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #e5dfd3', color: '#475569', textAlign: 'left' }}>
                      <th scope="col" style={{ padding: '10px 8px' }}>Protocol</th>
                      <th scope="col" style={{ padding: '10px 8px' }}>MAC Address &amp; Manufacturer</th>
                      <th scope="col" style={{ padding: '10px 8px' }}>Network / Device Name</th>
                      <th scope="col" style={{ padding: '10px 8px' }}>Signal</th>
                      <th scope="col" style={{ padding: '10px 8px' }}>Est. Distance</th>
                      <th scope="col" style={{ padding: '10px 8px' }}>Status</th>
                      <th scope="col" style={{ padding: '10px 8px' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDevices.map((dev) => {
                      const cleanName = sanitizeLabel(dev.name);
                      return (
                        <tr key={`${dev.protocol}-${dev.mac}`} style={{ borderBottom: '1px solid #e5dfd3' }}>
                          <td style={{ padding: '10px 8px' }}>
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', color: dev.protocol === 'Bluetooth' ? '#0284c7' : '#22c55e' }}>
                              {dev.protocol === 'Bluetooth' ? <Bluetooth size={14} aria-hidden="true" /> : <Wifi size={14} aria-hidden="true" />}
                              {dev.protocol}
                            </span>
                          </td>
                          <td style={{ padding: '10px 8px' }}>
                            <div style={{ fontFamily: 'monospace', fontWeight: 600 }}>{dev.mac}</div>
                            <div style={{ fontSize: '0.74rem', color: '#475569' }}>{sanitizeLabel(dev.vendor || 'Unknown Vendor')}</div>
                          </td>
                          <td style={{ padding: '10px 8px' }}>
                            <div>{cleanName} {dev.channel ? `(Ch ${dev.channel})` : ''}</div>
                            {dev.security && (
                              <div style={{ fontSize: '0.74rem', color: '#475569' }}>{sanitizeLabel(dev.security)}</div>
                            )}
                          </td>
                          <td style={{ padding: '10px 8px' }}>
                            <div>{dev.rssi} dBm</div>
                            {dev.trend && (
                              <div style={{ fontSize: '0.7rem', color: getTrendColor(dev.trend) }}>
                                {dev.trend}
                              </div>
                            )}
                          </td>
                          <td style={{ padding: '10px 8px' }}>~{dev.distance} m</td>
                          <td style={{ padding: '10px 8px' }}>
                            <span style={{ color: trustColor(dev.trust), fontWeight: 700, fontSize: '0.78rem' }}>
                              {dev.trust}
                            </span>
                          </td>
                          <td style={{ padding: '10px 8px' }}>
                            <div style={{ display: 'flex', gap: '6px' }}>
                              <motion.button {...BTN_MOTION}
                                type="button"
                                aria-pressed={dev.trust === 'TRUSTED'}
                                aria-label={`Mark ${cleanName || dev.mac} trusted`}
                                onClick={() => updateTrust(dev.mac, 'TRUSTED')}
                                title="Mark Trusted"
                                style={{ background: '#14532d', color: '#15803d', border: '1px solid #22c55e', borderRadius: '5px', padding: '6px 10px', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '0.74rem' }}
                              >
                                <Check size={13} aria-hidden="true" /> Trust
                              </motion.button>
                              <motion.button {...BTN_MOTION}
                                type="button"
                                aria-pressed={dev.trust === 'BLOCKED'}
                                aria-label={`Block ${cleanName || dev.mac}`}
                                onClick={() => updateTrust(dev.mac, 'BLOCKED')}
                                title="Block Device"
                                style={{ background: '#991b1b', color: '#fca5a5', border: '1px solid #ef4444', borderRadius: '5px', padding: '6px 10px', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '0.74rem' }}
                              >
                                <Ban size={13} aria-hidden="true" /> Block
                              </motion.button>
                              {dev.protocol !== 'Bluetooth' ? (
                                <button
                                  type="button"
                                  disabled={runningTest}
                                  aria-label={`Check PMF for ${cleanName || dev.mac}`}
                                  onClick={() => runPurpleTeamTest(dev, 'PMF_RESILIENCE')}
                                  style={{ background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '5px', padding: '6px 10px', cursor: runningTest ? 'not-allowed' : 'pointer', fontSize: '0.74rem', opacity: runningTest ? 0.6 : 1 }}
                                >
                                  Check PMF
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  disabled={runningTest}
                                  aria-label={`Check Services for ${cleanName || dev.mac}`}
                                  onClick={() => runPurpleTeamTest(dev, 'BT_SDP_SURFACE')}
                                  style={{ background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '5px', padding: '6px 10px', cursor: runningTest ? 'not-allowed' : 'pointer', fontSize: '0.74rem', opacity: runningTest ? 0.6 : 1 }}
                                >
                                  Check Services
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="devices-mobile-cards">
                {filteredDevices.map((dev) => {
                  const cleanName = sanitizeLabel(dev.name);
                  return (
                    <div key={`m-${dev.protocol}-${dev.mac}`} style={{ background: '#faf7f2', border: '1px solid #e5dfd3', borderRadius: '8px', padding: '12px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px' }}>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem', fontWeight: 600, color: dev.protocol === 'Bluetooth' ? '#0284c7' : '#22c55e' }}>
                          {dev.protocol === 'Bluetooth' ? <Bluetooth size={14} aria-hidden="true" /> : <Wifi size={14} aria-hidden="true" />}
                          {dev.protocol}
                        </span>
                        <span style={{ color: trustColor(dev.trust), fontWeight: 700, fontSize: '0.75rem' }}>{dev.trust}</span>
                      </div>
                      <div>
                        <div style={{ fontWeight: 600, fontSize: '0.88rem' }}>{cleanName} {dev.channel ? `(Ch ${dev.channel})` : ''}</div>
                        <div style={{ fontFamily: 'monospace', fontSize: '0.76rem', color: '#334155' }}>{dev.mac}</div>
                        <div style={{ fontSize: '0.73rem', color: '#475569' }}>
                          {sanitizeLabel(dev.vendor || 'Unknown Vendor')}{dev.security ? ` • ${sanitizeLabel(dev.security)}` : ''}
                        </div>
                      </div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.76rem', color: '#475569' }}>
                        <span>{dev.rssi} dBm ({dev.trend || 'Stable'})</span>
                        <span>~{dev.distance} m</span>
                      </div>
                      <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                        <motion.button {...BTN_MOTION}
                          type="button"
                          aria-pressed={dev.trust === 'TRUSTED'}
                          aria-label={`Mark ${cleanName || dev.mac} trusted`}
                          onClick={() => updateTrust(dev.mac, 'TRUSTED')}
                          style={{ background: '#14532d', color: '#15803d', border: '1px solid #22c55e', borderRadius: '5px', padding: '6px 10px', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '0.74rem' }}
                        >
                          <Check size={13} aria-hidden="true" /> Trust
                        </motion.button>
                        <motion.button {...BTN_MOTION}
                          type="button"
                          aria-pressed={dev.trust === 'BLOCKED'}
                          aria-label={`Block ${cleanName || dev.mac}`}
                          onClick={() => updateTrust(dev.mac, 'BLOCKED')}
                          style={{ background: '#991b1b', color: '#fca5a5', border: '1px solid #ef4444', borderRadius: '5px', padding: '6px 10px', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '0.74rem' }}
                        >
                          <Ban size={13} aria-hidden="true" /> Block
                        </motion.button>
                        <button
                          type="button"
                          disabled={runningTest}
                          onClick={() => runPurpleTeamTest(dev, dev.protocol !== 'Bluetooth' ? 'PMF_RESILIENCE' : 'BT_SDP_SURFACE')}
                          style={{ background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '5px', padding: '6px 10px', cursor: runningTest ? 'not-allowed' : 'pointer', fontSize: '0.74rem' }}
                        >
                          {dev.protocol !== 'Bluetooth' ? 'Check PMF' : 'Check Services'}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
              {filteredDevices.length === 0 && (
                <div style={{ padding: '16px 8px', color: '#475569', textAlign: 'center', fontSize: '0.84rem' }}>
                  {data.devices.length === 0
                    ? 'Scanning for nearby Wi-Fi networks and Bluetooth devices...'
                    : 'No devices match the current filter.'}
                </div>
              )}
          </motion.div>
        </main>

        {/* SECURITY ASSISTANT DRAWER */}
        {copilotOpen && (
          <CopilotDrawer
            closeRef={copilotCloseRef}
            loadingAi={loadingAi}
            copilotReply={copilotReply}
            copilotPrompt={copilotPrompt}
            runningCycle={runningCycle}
            onClose={() => setCopilotOpen(false)}
            onPromptChange={setCopilotPrompt}
            onSubmitQuestion={(q) => {
              setCopilotPrompt('');
              void queryCopilot('Current live Wi-Fi & Bluetooth scan state', q);
            }}
            onRunCycle={() => { void runPurpleCycle(); }}
          />
        )}

        {/* AUTHORIZED DEVICE TESTING DRAWER */}
        {purpleDrawerOpen && (
          <PurpleTestingDrawer
            closeRef={purpleCloseRef}
            devices={data.devices}
            devicePickerOpen={devicePickerOpen}
            selectedMac={selectedMac}
            selectedTest={selectedTest}
            authorizedOwner={authorizedOwner}
            runningTest={runningTest}
            drawerTestResult={drawerTestResult}
            onClose={() => setPurpleDrawerOpen(false)}
            onTogglePicker={() => setDevicePickerOpen(!devicePickerOpen)}
            onSelectMac={setSelectedMac}
            onSelectTest={setSelectedTest}
            onToggleAuthorized={setAuthorizedOwner}
            onExecute={() => {
              void (async () => {
                setRunningTest(true);
                const normalizedMac = selectedMac.trim().toUpperCase();
                setDrawerTestResult(`Executing ${selectedTest} on ${normalizedMac}...`);
                try {
                  const matched = data.devices.find((d) => d.mac.toUpperCase() === normalizedMac);
                  const res = await fetch(`${API_BASE_URL}/api/purpleteam/execute`, {
                    method: 'POST',
                    headers: authHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify({
                      test_type: selectedTest,
                      target_mac: normalizedMac,
                      channel: matched?.channel || 6,
                      authorized_owner: authorizedOwner,
                    }),
                  });
                  const text = await res.text();
                  let parsed: unknown = text;
                  try {
                    parsed = JSON.parse(text);
                  } catch {
                    // Non-JSON response
                  }
                  if (!res.ok) {
                    const detail = typeof parsed === 'object' && parsed && 'detail' in parsed ? String((parsed as { detail: unknown }).detail) : `HTTP ${res.status}`;
                    setDrawerTestResult(`Execution failed: ${detail}`);
                  } else {
                    setDrawerTestResult(typeof parsed === 'string' ? parsed : JSON.stringify(parsed, null, 2));
                  }
                } catch {
                  setDrawerTestResult('Backend unreachable. Start FastAPI backend to execute validation tests.');
                } finally {
                  setRunningTest(false);
                }
              })();
            }}
          />
        )}
      </motion.div>
    </MotionConfig>
  );
}
