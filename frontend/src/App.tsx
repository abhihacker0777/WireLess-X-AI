import { useEffect, useRef, useState } from 'react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend
} from 'recharts';
import {
  ShieldAlert, Wifi, Bluetooth, Activity, FileDown, Bot, Check, Ban, Radar, Lock, Volume2, VolumeX
} from 'lucide-react';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';
const WS_URL = import.meta.env.VITE_WS_URL || 'ws://localhost:8000/ws/telemetry';
const API_TOKEN = import.meta.env.VITE_API_TOKEN || '';

function authHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...(extra || {}) };
  if (API_TOKEN) headers.Authorization = `Bearer ${API_TOKEN}`;
  return headers;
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
  protocol: 'Wi-Fi' | 'Bluetooth';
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
  spectrum: Array.from({ length: 13 }, (_, i) => ({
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
    osc.start();
    osc.stop(ctx.currentTime + 0.35);
  } catch {
    // Ignore autoplay restrictions before first click
  }
}

export default function App() {
  const [data, setData] = useState<TelemetryState>(INITIAL_STATE);
  const [live, setLive] = useState(false);
  const [soundEnabled, setSoundEnabled] = useState(true);
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [copilotPrompt, setCopilotPrompt] = useState('');
  const [copilotReply, setCopilotReply] = useState('Ask a question about any alert or wireless security issue below.');
  const [loadingAi, setLoadingAi] = useState(false);
  const [activeResult, setActiveResult] = useState<string>('');
  const [purpleCycle, setPurpleCycle] = useState<PurpleCycleResult | null>(null);
  const [runningCycle, setRunningCycle] = useState(false);
  const [purpleDrawerOpen, setPurpleDrawerOpen] = useState(false);
  const [selectedMac, setSelectedMac] = useState<string>('');
  const [selectedTest, setSelectedTest] = useState<string>('PMF_RESILIENCE');
  const [authorizedOwner, setAuthorizedOwner] = useState<boolean>(false);
  const [runningTest, setRunningTest] = useState<boolean>(false);
  const [ledgerStatus, setLedgerStatus] = useState<string>('');
  const [deviceFilter, setDeviceFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const lastAlertIdRef = useRef<string>('');
  const soundEnabledRef = useRef<boolean>(soundEnabled);
  soundEnabledRef.current = soundEnabled;

  // WebSocket with automatic exponential backoff reconnect
  useEffect(() => {
    let ws: WebSocket | null = null;
    let retryMs = 1000;
    let timer: number | null = null;
    let unmounted = false;

    const connect = () => {
      if (unmounted) return;
      const wsEndpoint = API_TOKEN ? `${WS_URL}?token=${encodeURIComponent(API_TOKEN)}` : WS_URL;
      ws = new WebSocket(wsEndpoint);
      ws.onopen = () => {
        setLive(true);
        retryMs = 1000;
      };
      ws.onclose = () => {
        setLive(false);
        if (!unmounted) {
          timer = window.setTimeout(connect, retryMs);
          retryMs = Math.min(retryMs * 2, 15000);
        }
      };
      ws.onmessage = (e) => {
        const parsed: TelemetryState = JSON.parse(e.data);
        const newest = parsed.alerts[0];
        if (soundEnabledRef.current && newest && newest.id !== lastAlertIdRef.current && newest.severity === 'CRITICAL') {
          playSocChime();
        }
        if (newest) lastAlertIdRef.current = newest.id;
        setData(parsed);
      };
    };

    connect();
    return () => {
      unmounted = true;
      if (timer !== null) window.clearTimeout(timer);
      ws?.close();
    };
  }, []);

  const updateTrust = async (mac: string, status: 'TRUSTED' | 'BLOCKED') => {
    setData((prev) => ({
      ...prev,
      devices: prev.devices.map((d) => (d.mac === mac ? { ...d, trust: status } : d))
    }));
    try {
      await fetch(`${API_BASE_URL}/api/devices/${encodeURIComponent(mac)}/trust`, {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ status })
      });
    } catch {
      // Optimistic update preserved
    }
  };

  const ackAlert = async (alertId: string) => {
    setData((prev) => ({
      ...prev,
      alerts: prev.alerts.map((a) => (a.id === alertId ? { ...a, acknowledged: true } : a))
    }));
    try {
      await fetch(`${API_BASE_URL}/api/alerts/${encodeURIComponent(alertId)}/ack`, {
        method: 'POST',
        headers: authHeaders()
      });
    } catch {
      // Ignore network error
    }
  };

  const queryCopilot = async (contextText: string, questionText?: string) => {
    setCopilotOpen(true);
    setLoadingAi(true);
    try {
      const res = await fetch(`${API_BASE_URL}/api/copilot`, {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          context: contextText,
          question: questionText || copilotPrompt || 'Explain this threat and give mitigation steps.'
        })
      });
      const json = await res.json();
      setCopilotReply(!res.ok ? (json.detail || 'Error querying Gemini API.') : json.reply);
    } catch {
      setCopilotReply('Backend unreachable. Start FastAPI backend to query Gemini API.');
    }
    setLoadingAi(false);
  };

  const runPurpleCycle = async () => {
    setRunningCycle(true);
    const summary = `Risk ${data.riskScore}/100, ${data.devices.length} devices (${data.devices.map((d) => `${d.protocol}:${d.name}[${d.trust}]`).join(', ')}), ${data.alerts.length} alerts`;
    try {
      const res = await fetch(`${API_BASE_URL}/api/ai/purple-cycle?summary=${encodeURIComponent(summary)}`, {
        method: 'POST',
        headers: authHeaders()
      });
      const json = await res.json();
      if (!res.ok) {
        setActiveResult(json.detail || 'Error running Gemini security analysis.');
      } else {
        setPurpleCycle(json as PurpleCycleResult);
      }
    } catch {
      setActiveResult('Backend unreachable. Start FastAPI backend to run the security analysis.');
    }
    setRunningCycle(false);
  };

  const runPurpleTeamTest = async (dev: DeviceItem, testType: string) => {
    const confirmed = window.confirm(
      `Confirm that ${dev.mac} (${dev.name}) is your own authorized device before running ${testType}.`
    );
    if (!confirmed) return;

    setActiveResult(`Executing ${testType} on ${dev.mac}...`);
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
      const json = await res.json();
      setActiveResult(JSON.stringify(json, null, 2));
    } catch {
      setActiveResult(`Backend unreachable. Start FastAPI backend to execute ${testType} on ${dev.mac}.`);
    }
  };

  const verifyLedger = async () => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/ledger/verify`);
      const json = await res.json();
      setLedgerStatus(
        json.valid
          ? `Integrity verified (${json.checked} records)`
          : `Tamper detected at record #${json.broken_at_id}`
      );
    } catch {
      setLedgerStatus('Backend unreachable');
    }
  };

  const downloadAuthenticatedFile = async (path: string, fallbackName: string) => {
    try {
      const res = await fetch(`${API_BASE_URL}${path}`, { headers: authHeaders() });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setActiveResult(err.detail || `Download failed (HTTP ${res.status})`);
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = fallbackName;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setActiveResult('Backend unreachable during file download.');
    }
  };

  const sevColor = (s: AlertItem['severity']) =>
    s === 'CRITICAL' ? '#ef4444' : s === 'HIGH' ? '#f97316' : s === 'MEDIUM' ? '#eab308' : '#38bdf8';

  const trustColor = (t: DeviceItem['trust']) =>
    t === 'TRUSTED' ? '#22c55e' : t === 'BLOCKED' ? '#ef4444' : '#eab308';

  const filteredDevices = data.devices.filter((d) => {
    if (deviceFilter === 'WIFI' && d.protocol !== 'Wi-Fi') return false;
    if (deviceFilter === 'BT' && d.protocol !== 'Bluetooth') return false;
    if (deviceFilter === 'UNKNOWN' && d.trust !== 'UNKNOWN') return false;
    if (deviceFilter === 'BLOCKED' && d.trust !== 'BLOCKED') return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        d.mac.toLowerCase().includes(q) ||
        d.name.toLowerCase().includes(q) ||
        (d.vendor || '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <div className="wsoc-container">
      {/* HEADER */}
      <header style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '12px', borderBottom: '1px solid #1e293b', paddingBottom: '16px', marginBottom: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <ShieldAlert size={34} color="#38bdf8" />
          <div>
            <h1 style={{ margin: 0, fontSize: '1.45rem', letterSpacing: '0.06em' }}>WIRELESS-X AI</h1>
            <span style={{ fontSize: '0.8rem', color: '#94a3b8' }}>Wireless Threat Detection, Proximity Radar &amp; Security Audit Console</span>
          </div>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
          <span style={{ background: '#111827', border: '1px solid #1f2937', padding: '7px 10px', borderRadius: '8px', fontSize: '0.78rem', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: live ? '#22c55e' : '#eab308' }} />
            {live ? 'Sensor Online' : 'Waiting for Sensor'}
          </span>

          {live && data.hardware && (
            <span style={{ background: '#111827', border: '1px solid #1f2937', padding: '7px 10px', borderRadius: '8px', fontSize: '0.75rem', color: '#94a3b8', display: 'flex', gap: '8px' }}>
              <span style={{ color: data.hardware.bt_online ? '#4ade80' : '#f87171' }}>
                BT:{data.hardware.bt_iface || 'hci0'}
              </span>
              <span style={{ color: data.hardware.wifi_online ? '#4ade80' : '#f87171' }}>
                WiFi:{data.hardware.wifi_iface || 'wlan1'}
              </span>
              <span style={{ color: data.hardware.mon_online ? '#4ade80' : '#eab308' }}>
                Mon:{data.hardware.mon_iface || 'wlan1mon'}
              </span>
            </span>
          )}

          <button
            onClick={() => setSoundEnabled(!soundEnabled)}
            style={{ background: '#1e293b', color: '#e2e8f0', border: '1px solid #334155', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem' }}
          >
            {soundEnabled ? <Volume2 size={15} /> : <VolumeX size={15} />}
            {soundEnabled ? 'Alerts Sound On' : 'Muted'}
          </button>

          <button
            onClick={() => setPurpleDrawerOpen(!purpleDrawerOpen)}
            style={{ background: '#7c3aed', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', fontWeight: 600, fontSize: '0.8rem' }}
          >
            Security Tests
          </button>

          <button
            onClick={() => setCopilotOpen(!copilotOpen)}
            style={{ background: '#1d4ed8', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, fontSize: '0.8rem' }}
          >
            <Bot size={15} /> Security Assistant
          </button>

          <button
            onClick={() => downloadAuthenticatedFile('/api/capture/pcap', 'wireless_x_live.pcap')}
            style={{ background: '#0369a1', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem', fontWeight: 600 }}
          >
            <FileDown size={14} /> Wi-Fi PCAP
          </button>

          <button
            onClick={() => downloadAuthenticatedFile('/api/capture/btsnoop', 'wireless_x_bt.btsnoop')}
            style={{ background: '#0284c7', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem', fontWeight: 600 }}
          >
            <FileDown size={14} /> BT Capture
          </button>

          <button
            onClick={() => downloadAuthenticatedFile('/api/export/devices.csv', 'wireless_x_devices.csv')}
            style={{ background: '#1e293b', color: '#e2e8f0', border: '1px solid #334155', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem', fontWeight: 600 }}
          >
            <FileDown size={14} /> Export CSV
          </button>

          <button
            onClick={() => downloadAuthenticatedFile('/api/report/pdf', 'WirelessX_Forensic_Report.pdf')}
            style={{ background: '#0f766e', color: '#fff', border: 'none', padding: '8px 12px', borderRadius: '8px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '5px', fontSize: '0.8rem', fontWeight: 600 }}
          >
            <FileDown size={14} /> Export Report
          </button>
        </div>
      </header>

      {/* KPI STRIP */}
      <div className="kpi-grid">
        <div style={{ background: '#0f172a', padding: '16px', borderRadius: '10px', border: '1px solid #1e293b' }}>
          <div style={{ color: '#94a3b8', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between' }}>
            <span>Risk Score</span> <Activity size={16} color="#ef4444" />
          </div>
          <div style={{ fontSize: '1.9rem', fontWeight: 700, color: data.riskScore > 60 ? '#ef4444' : '#22c55e', marginTop: '6px' }}>
            {data.riskScore} / 100
          </div>
        </div>

        <div style={{ background: '#0f172a', padding: '16px', borderRadius: '10px', border: '1px solid #1e293b' }}>
          <div style={{ color: '#94a3b8', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between' }}>
            <span>Bluetooth Devices</span> <Bluetooth size={16} color="#38bdf8" />
          </div>
          <div style={{ fontSize: '1.9rem', fontWeight: 700, marginTop: '6px' }}>
            {data.devices.filter((d) => d.protocol === 'Bluetooth').length}
          </div>
        </div>

        <div style={{ background: '#0f172a', padding: '16px', borderRadius: '10px', border: '1px solid #1e293b' }}>
          <div style={{ color: '#94a3b8', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between' }}>
            <span>Wi-Fi Devices &amp; APs</span> <Wifi size={16} color="#22c55e" />
          </div>
          <div style={{ fontSize: '1.9rem', fontWeight: 700, marginTop: '6px' }}>
            {data.devices.filter((d) => d.protocol === 'Wi-Fi').length}
          </div>
          {data.analytics?.clusters && (
            <div style={{ fontSize: '0.72rem', color: '#94a3b8', marginTop: '4px' }}>
              DBSCAN clusters: {data.analytics.clusters.estimated_physical_clusters} ({data.analytics.clusters.private_mac_count} private MACs)
            </div>
          )}
        </div>

        <div style={{ background: '#0f172a', padding: '16px', borderRadius: '10px', border: '1px solid #1e293b' }}>
          <div style={{ color: '#94a3b8', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span>Audit Log</span>
            <button
              onClick={verifyLedger}
              style={{ background: '#1e293b', color: '#38bdf8', border: '1px solid #334155', borderRadius: '4px', padding: '2px 7px', fontSize: '0.7rem', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px' }}
            >
              <Lock size={12} /> Verify
            </button>
          </div>
          <div style={{ fontSize: '1.05rem', fontWeight: 600, color: '#22c55e', marginTop: '14px' }}>
            {data.alerts.length} Verified {data.alerts.length === 1 ? 'Event' : 'Events'}
          </div>
          {ledgerStatus && (
            <div style={{ fontSize: '0.72rem', color: ledgerStatus.startsWith('Integrity') ? '#4ade80' : '#f87171', marginTop: '4px' }}>
              {ledgerStatus}
            </div>
          )}
        </div>
      </div>

      {/* VISUALIZATION ROW */}
      <div className="viz-grid">
        {/* 2.4 & 5 GHz Spectrum Chart */}
        <div style={{ background: '#0f172a', padding: '16px', borderRadius: '10px', border: '1px solid #1e293b' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
            <h3 style={{ margin: 0, fontSize: '0.95rem' }}>2.4 &amp; 5 GHz Channel Activity</h3>
            {data.analytics?.activeChannel && (
              <span style={{ fontSize: '0.72rem', color: '#94a3b8' }}>Sniffing Ch {data.analytics.activeChannel}</span>
            )}
          </div>
          <div style={{ width: '100%', height: 250 }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.spectrum}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="channel" stroke="#94a3b8" fontSize={11} />
                <YAxis width="auto" stroke="#94a3b8" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#090d16', borderColor: '#334155' }} />
                <Legend />
                <Area type="monotone" dataKey="wifiCongestion" name="Wi-Fi Activity %" stroke="#a855f7" fill="#a855f7" fillOpacity={0.25} />
                <Area type="monotone" dataKey="btActivity" name="Bluetooth Activity %" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.25} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Spatial RSSI Proximity Radar */}
        <div style={{ background: '#0f172a', padding: '16px', borderRadius: '10px', border: '1px solid #1e293b', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
          <h3 style={{ margin: '0 0 8px 0', fontSize: '0.95rem', width: '100%', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <Radar size={16} color="#38bdf8" /> Nearby Device Radar
          </h3>
          <svg className="radar-svg" width="240" height="240" viewBox="0 0 240 240">
            <circle cx="120" cy="120" r="100" fill="none" stroke="#1e293b" strokeWidth="1" />
            <circle cx="120" cy="120" r="68" fill="none" stroke="#1e293b" strokeWidth="1" />
            <circle cx="120" cy="120" r="36" fill="rgba(239, 68, 68, 0.08)" stroke="#ef4444" strokeDasharray="4 3" strokeWidth="1.2" />
            <line x1="120" y1="15" x2="120" y2="225" stroke="#1e293b" strokeWidth="1" />
            <line x1="15" y1="120" x2="225" y2="120" stroke="#1e293b" strokeWidth="1" />
            <circle cx="120" cy="120" r="4" fill="#38bdf8" />
            {data.devices.map((dev, idx) => {
              const angle = (idx * 137.5 * Math.PI) / 180;
              const radius = Math.min(dev.distance * 18, 98);
              const x = 120 + radius * Math.cos(angle);
              const y = 120 + radius * Math.sin(angle);
              const dotColor = dev.trust === 'TRUSTED' ? '#22c55e' : dev.distance < 2.0 ? '#ef4444' : '#38bdf8';
              return (
                <g key={dev.mac}>
                  <circle cx={x} cy={y} r="5.5" fill={dotColor} stroke="#070b14" strokeWidth="1.5">
                    <title>{`${dev.name} (${dev.mac}) ~${dev.distance}m`}</title>
                  </circle>
                </g>
              );
            })}
          </svg>
          <span style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Inner red circle: within 2 meters</span>
          {data.analytics?.graph && (
            <span style={{ fontSize: '0.72rem', color: '#64748b', marginTop: '4px' }}>
              Graph: {data.analytics.graph.nodes} nodes, {data.analytics.graph.edges} links
            </span>
          )}
        </div>

        {/* Security Alerts */}
        <div style={{ background: '#0f172a', padding: '16px', borderRadius: '10px', border: '1px solid #1e293b', display: 'flex', flexDirection: 'column' }}>
          <h3 style={{ margin: '0 0 12px 0', fontSize: '0.95rem' }}>Security Alerts</h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', maxHeight: '250px', overflowY: 'auto', flex: 1 }}>
            {data.alerts.length === 0 ? (
              <div style={{ color: '#64748b', fontSize: '0.82rem', padding: '12px 0' }}>
                No security alerts recorded yet.
              </div>
            ) : data.alerts.map((a) => (
              <div key={a.id} style={{ background: '#070b14', padding: '10px', borderRadius: '8px', borderLeft: `4px solid ${sevColor(a.severity)}`, opacity: a.acknowledged ? 0.6 : 1 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem' }}>
                  <span style={{ color: sevColor(a.severity), fontWeight: 700 }}>{a.severity} • {a.mitre}</span>
                  <span style={{ color: '#64748b' }}>{a.timestamp}</span>
                </div>
                <div style={{ fontWeight: 600, fontSize: '0.85rem', margin: '3px 0' }}>{a.title}</div>
                <div style={{ fontSize: '0.78rem', color: '#94a3b8' }}>{a.detail}</div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '6px', gap: '6px' }}>
                  <span style={{ fontSize: '0.68rem', fontFamily: 'monospace', color: '#475569' }}>SHA256: {a.hash}...</span>
                  <div style={{ display: 'flex', gap: '6px' }}>
                    {!a.acknowledged && (
                      <button
                        onClick={() => ackAlert(a.id)}
                        style={{ background: '#1e293b', color: '#4ade80', border: 'none', borderRadius: '4px', padding: '3px 8px', fontSize: '0.72rem', cursor: 'pointer' }}
                      >
                        Acknowledge
                      </button>
                    )}
                    <button
                      onClick={() => queryCopilot(`${a.title} (${a.mitre}): ${a.detail}`)}
                      style={{ background: '#1e293b', color: '#38bdf8', border: 'none', borderRadius: '4px', padding: '3px 8px', fontSize: '0.72rem', cursor: 'pointer' }}
                    >
                      Ask AI
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* RESULT BANNER */}
      {activeResult && (
        <div style={{ background: '#1e1b4b', border: '1px solid #7c3aed', borderRadius: '10px', padding: '12px 16px', marginBottom: '20px', display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '12px' }}>
          <pre style={{ margin: 0, fontSize: '0.8rem', color: '#e9d5ff', whiteSpace: 'pre-wrap', fontFamily: 'monospace', flex: 1 }}>
            {activeResult}
          </pre>
          <button
            onClick={() => setActiveResult('')}
            style={{ background: 'none', border: 'none', color: '#c4b5fd', cursor: 'pointer', fontSize: '0.9rem' }}
          >
            ✕
          </button>
        </div>
      )}

      {/* AI SECURITY REVIEW PANEL */}
      <div style={{ background: '#0f172a', padding: '18px', borderRadius: '10px', border: '1px solid #1e293b', marginBottom: '20px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', flexWrap: 'wrap', gap: '10px' }}>
          <h3 style={{ margin: 0, fontSize: '1rem', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Bot size={18} color="#a855f7" /> AI Security Review
          </h3>
          <button
            onClick={runPurpleCycle}
            disabled={runningCycle}
            style={{ background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '8px', padding: '8px 14px', cursor: 'pointer', fontWeight: 600, fontSize: '0.82rem', opacity: runningCycle ? 0.7 : 1 }}
          >
            {runningCycle ? 'Analyzing...' : 'Run Security Analysis'}
          </button>
        </div>

        <div className="agents-grid">
          <div style={{ background: '#070b14', padding: '14px', borderRadius: '8px', borderTop: '3px solid #ef4444' }}>
            <div style={{ fontSize: '0.78rem', fontWeight: 700, color: '#ef4444', marginBottom: '6px' }}>Red Team Assessment</div>
            <div style={{ fontSize: '0.8rem', color: '#cbd5e1', whiteSpace: 'pre-line', lineHeight: 1.45 }}>
              {purpleCycle ? purpleCycle.red_plan : 'Run a security analysis to identify the highest-risk weakness on your authorized devices.'}
            </div>
          </div>

          <div style={{ background: '#070b14', padding: '14px', borderRadius: '8px', borderTop: '3px solid #38bdf8' }}>
            <div style={{ fontSize: '0.78rem', fontWeight: 700, color: '#38bdf8', marginBottom: '6px' }}>Blue Team Recommendations</div>
            <div style={{ fontSize: '0.8rem', color: '#cbd5e1', whiteSpace: 'pre-line', lineHeight: 1.45 }}>
              {purpleCycle ? purpleCycle.blue_defense : 'Provides practical router and Linux hardening steps based on the current scan.'}
            </div>
          </div>

          <div style={{ background: '#070b14', padding: '14px', borderRadius: '8px', borderTop: '3px solid #a855f7' }}>
            <div style={{ fontSize: '0.78rem', fontWeight: 700, color: '#a855f7', marginBottom: '6px' }}>
              Overall Coverage {purpleCycle?.purple_report?.detection_coverage_pct !== undefined ? `(${purpleCycle.purple_report.detection_coverage_pct}%)` : ''}
            </div>
            <div style={{ fontSize: '0.8rem', color: '#cbd5e1', whiteSpace: 'pre-line', lineHeight: 1.45 }}>
              {purpleCycle?.purple_report?.hardening_command
                ? `Recommended Command:\n${purpleCycle.purple_report.hardening_command}`
                : 'Summarizes detection coverage and lists the top hardening command.'}
            </div>
          </div>
        </div>
      </div>

      {/* DETECTED WIRELESS DEVICES TABLE */}
      <div style={{ background: '#0f172a', padding: '18px', borderRadius: '10px', border: '1px solid #1e293b', overflowX: 'auto' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', flexWrap: 'wrap', gap: '10px' }}>
          <h3 style={{ margin: 0, fontSize: '1rem' }}>Detected Wireless Devices</h3>
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search MAC, SSID, or vendor..."
              style={{ background: '#070b14', border: '1px solid #334155', borderRadius: '6px', padding: '6px 10px', color: '#e2e8f0', fontSize: '0.8rem' }}
            />
            {(['ALL', 'WIFI', 'BT', 'UNKNOWN', 'BLOCKED'] as const).map((f) => (
              <button
                key={f}
                onClick={() => setDeviceFilter(f)}
                style={{
                  background: deviceFilter === f ? '#2563eb' : '#1e293b',
                  color: '#e2e8f0',
                  border: '1px solid #334155',
                  borderRadius: '6px',
                  padding: '5px 10px',
                  cursor: 'pointer',
                  fontSize: '0.75rem',
                  fontWeight: deviceFilter === f ? 600 : 400
                }}
              >
                {f === 'ALL' ? 'All' : f === 'WIFI' ? 'Wi-Fi' : f === 'BT' ? 'Bluetooth' : f === 'UNKNOWN' ? 'Unknown' : 'Blocked'}
              </button>
            ))}
          </div>
        </div>

        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.84rem' }}>
          <thead>
            <tr style={{ borderBottom: '1px solid #1e293b', color: '#94a3b8', textAlign: 'left' }}>
              <th style={{ padding: '10px 8px' }}>Protocol</th>
              <th style={{ padding: '10px 8px' }}>MAC Address &amp; Manufacturer</th>
              <th style={{ padding: '10px 8px' }}>Network / Device Name</th>
              <th style={{ padding: '10px 8px' }}>Signal</th>
              <th style={{ padding: '10px 8px' }}>Est. Distance</th>
              <th style={{ padding: '10px 8px' }}>Status</th>
              <th style={{ padding: '10px 8px' }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {filteredDevices.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ padding: '16px 8px', color: '#64748b', textAlign: 'center' }}>
                  {data.devices.length === 0
                    ? 'Scanning for nearby Wi-Fi networks and Bluetooth devices...'
                    : 'No devices match the current filter.'}
                </td>
              </tr>
            ) : filteredDevices.map((dev) => (
              <tr key={dev.mac} style={{ borderBottom: '1px solid #1e293b' }}>
                <td style={{ padding: '10px 8px' }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', color: dev.protocol === 'Wi-Fi' ? '#22c55e' : '#38bdf8' }}>
                    {dev.protocol === 'Wi-Fi' ? <Wifi size={14} /> : <Bluetooth size={14} />}
                    {dev.protocol}
                  </span>
                </td>
                <td style={{ padding: '10px 8px' }}>
                  <div style={{ fontFamily: 'monospace', fontWeight: 600 }}>{dev.mac}</div>
                  <div style={{ fontSize: '0.74rem', color: '#94a3b8' }}>{dev.vendor || 'Unknown Vendor'}</div>
                </td>
                <td style={{ padding: '10px 8px' }}>
                  <div>{dev.name} {dev.channel ? `(Ch ${dev.channel})` : ''}</div>
                  {dev.security && (
                    <div style={{ fontSize: '0.74rem', color: '#94a3b8' }}>{dev.security}</div>
                  )}
                </td>
                <td style={{ padding: '10px 8px' }}>
                  <div>{dev.rssi} dBm</div>
                  {dev.trend && (
                    <div style={{ fontSize: '0.7rem', color: dev.trend === 'Approaching' ? '#f97316' : dev.trend === 'Moving Away' ? '#38bdf8' : '#64748b' }}>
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
                    <button
                      onClick={() => updateTrust(dev.mac, 'TRUSTED')}
                      title="Mark Trusted"
                      style={{ background: '#14532d', color: '#4ade80', border: '1px solid #22c55e', borderRadius: '5px', padding: '4px 8px', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '0.74rem' }}
                    >
                      <Check size={13} /> Trust
                    </button>
                    <button
                      onClick={() => updateTrust(dev.mac, 'BLOCKED')}
                      title="Block Device"
                      style={{ background: '#7f1d1d', color: '#fca5a5', border: '1px solid #ef4444', borderRadius: '5px', padding: '4px 8px', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '0.74rem' }}
                    >
                      <Ban size={13} /> Block
                    </button>
                    {dev.protocol === 'Wi-Fi' ? (
                      <button
                        onClick={() => runPurpleTeamTest(dev, 'PMF_RESILIENCE')}
                        style={{ background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '5px', padding: '4px 8px', cursor: 'pointer', fontSize: '0.74rem' }}
                      >
                        Check PMF
                      </button>
                    ) : (
                      <button
                        onClick={() => runPurpleTeamTest(dev, 'BT_SDP_SURFACE')}
                        style={{ background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '5px', padding: '4px 8px', cursor: 'pointer', fontSize: '0.74rem' }}
                      >
                        Check Services
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* SECURITY ASSISTANT DRAWER */}
      {copilotOpen && (
        <div className="copilot-drawer">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
            <strong style={{ display: 'flex', alignItems: 'center', gap: '6px', color: '#38bdf8' }}>
              <Bot size={16} /> Security Assistant
            </strong>
            <button onClick={() => setCopilotOpen(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>✕</button>
          </div>
          <div style={{ background: '#070b14', padding: '10px', borderRadius: '8px', fontSize: '0.82rem', minHeight: '95px', maxHeight: '190px', overflowY: 'auto', marginBottom: '10px', lineHeight: 1.45, whiteSpace: 'pre-line' }}>
            {loadingAi ? 'Analyzing...' : copilotReply}
          </div>
          <div style={{ display: 'flex', gap: '6px', marginBottom: '8px' }}>
            <input
              value={copilotPrompt}
              onChange={(e) => setCopilotPrompt(e.target.value)}
              placeholder="Ask a security question..."
              style={{ flex: 1, background: '#070b14', border: '1px solid #334155', borderRadius: '6px', padding: '7px', color: '#fff', fontSize: '0.8rem' }}
            />
            <button
              onClick={() => queryCopilot('Current live Wi-Fi & Bluetooth scan state', copilotPrompt)}
              style={{ background: '#2563eb', color: '#fff', border: 'none', borderRadius: '6px', padding: '7px 12px', cursor: 'pointer', fontSize: '0.8rem' }}
            >
              Send
            </button>
          </div>
          <button
            onClick={runPurpleCycle}
            disabled={runningCycle}
            style={{ width: '100%', background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '6px', padding: '7px 12px', cursor: 'pointer', fontSize: '0.78rem', fontWeight: 600 }}
          >
            {runningCycle ? 'Analyzing...' : 'Run Security Analysis'}
          </button>
        </div>
      )}

      {/* AUTHORIZED DEVICE TESTING DRAWER */}
      {purpleDrawerOpen && (
        <div className="purple-drawer">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid #1e293b', paddingBottom: '12px' }}>
            <strong style={{ color: '#c4b5fd', fontSize: '1rem' }}>Authorized Device Testing</strong>
            <button onClick={() => setPurpleDrawerOpen(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', fontSize: '1rem' }}>✕</button>
          </div>

          <label style={{ fontSize: '0.78rem', color: '#94a3b8' }}>
            Target Device (from live scan)
            <select
              value={selectedMac}
              onChange={(e) => setSelectedMac(e.target.value)}
              style={{ width: '100%', marginTop: '4px', background: '#070b14', color: '#e2e8f0', border: '1px solid #334155', borderRadius: '6px', padding: '8px', fontSize: '0.82rem' }}
            >
              <option value="">-- Select discovered device or enter MAC below --</option>
              {data.devices.map((d) => (
                <option key={d.mac} value={d.mac}>
                  {d.protocol} | {d.mac} ({d.name})
                </option>
              ))}
            </select>
          </label>

          <label style={{ fontSize: '0.78rem', color: '#94a3b8' }}>
            Target MAC Address
            <input
              value={selectedMac}
              onChange={(e) => setSelectedMac(e.target.value)}
              placeholder="AA:BB:CC:DD:EE:FF"
              style={{ width: '100%', marginTop: '4px', background: '#070b14', color: '#e2e8f0', border: '1px solid #334155', borderRadius: '6px', padding: '8px', fontSize: '0.82rem', fontFamily: 'monospace', boxSizing: 'border-box' }}
            />
          </label>

          <label style={{ fontSize: '0.78rem', color: '#94a3b8' }}>
            Validation Test
            <select
              value={selectedTest}
              onChange={(e) => setSelectedTest(e.target.value)}
              style={{ width: '100%', marginTop: '4px', background: '#070b14', color: '#e2e8f0', border: '1px solid #334155', borderRadius: '6px', padding: '8px', fontSize: '0.82rem' }}
            >
              <option value="PMF_RESILIENCE">PMF_RESILIENCE (Wi-Fi 802.11w Audit)</option>
              <option value="HANDSHAKE_AUDIT">HANDSHAKE_AUDIT (4s EAPOL Capture)</option>
              <option value="BT_SDP_SURFACE">BT_SDP_SURFACE (Bluetooth SDP Enum)</option>
              <option value="BT_L2CAP_AUDIT">BT_L2CAP_AUDIT (Bluetooth L2CAP Ping)</option>
            </select>
          </label>

          <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.78rem', color: '#cbd5e1', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={authorizedOwner}
              onChange={(e) => setAuthorizedOwner(e.target.checked)}
            />
            I confirm this MAC belongs to my own authorized lab device.
          </label>

          <button
            disabled={runningTest || !selectedMac.trim()}
            onClick={async () => {
              setRunningTest(true);
              setActiveResult(`Executing ${selectedTest} on ${selectedMac}...`);
              try {
                const matched = data.devices.find((d) => d.mac === selectedMac.toUpperCase());
                const res = await fetch(`${API_BASE_URL}/api/purpleteam/execute`, {
                  method: 'POST',
                  headers: authHeaders({ 'Content-Type': 'application/json' }),
                  body: JSON.stringify({
                    test_type: selectedTest,
                    target_mac: selectedMac.trim(),
                    channel: matched?.channel || 6,
                    authorized_owner: authorizedOwner
                  })
                });
                const json = await res.json();
                setActiveResult(JSON.stringify(json, null, 2));
              } catch {
                setActiveResult('Backend unreachable. Start FastAPI backend to execute validation tests.');
              }
              setRunningTest(false);
            }}
            style={{ background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '8px', padding: '10px', cursor: 'pointer', fontWeight: 600, fontSize: '0.84rem', opacity: !selectedMac.trim() ? 0.5 : 1 }}
          >
            {runningTest ? 'Executing...' : 'Execute Validation Test'}
          </button>

          <div style={{ flex: 1, background: '#070b14', border: '1px solid #1e293b', borderRadius: '8px', padding: '10px', overflowY: 'auto', fontFamily: 'monospace', fontSize: '0.76rem', color: '#e9d5ff', whiteSpace: 'pre-wrap' }}>
            {activeResult || 'Select a device and test above to view the results here.'}
          </div>
        </div>
      )}
    </div>
  );
}
