"use client";

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Play, X, Cpu, Server, Printer, Video, HardDrive, Wifi, Clock, Search, Download, Radio, ShieldCheck, AlertTriangle } from 'lucide-react';

export interface NetworkDevice {
  id: string;
  hostname: string;
  ip: string;
  mac?: string;
  os?: string;
  type: 'server' | 'workstation' | 'printer' | 'nas' | 'iot' | 'router' | 'switch';
  status: 'clean' | 'medium' | 'critical' | 'offline';
  ports: number;
  findings: number;
  risk: number | null;
  lastScan: string;
  services: { port: number; service: string; version?: string; cpe?: string }[];
}

const STATUS_COLORS: Record<string, string> = {
  clean: '#22c55e',
  medium: '#eab308',
  critical: '#ef4444',
  offline: '#64748b',
};

const STATUS_BG: Record<string, string> = {
  clean: 'rgba(34,197,94,0.12)',
  medium: 'rgba(234,179,8,0.12)',
  critical: 'rgba(239,68,68,0.12)',
  offline: 'rgba(100,116,139,0.12)',
};

const STATUS_LABELS: Record<string, string> = {
  clean: 'Чисто',
  medium: 'Внимание',
  critical: 'Критично',
  offline: 'Недоступно',
};

const TYPE_ICONS: Record<string, any> = {
  server: Server,
  workstation: Cpu,
  printer: Printer,
  nas: HardDrive,
  iot: Video,
  router: Wifi,
  switch: Wifi,
};

const SCAN_PROFILES = [
  { value: 'discovery', label: 'Быстрое', desc: 'Nmap обнаружение хостов', icon: '⚡' },
  { value: 'full', label: 'Полный', desc: 'Nmap + Nuclei + Trivy + ОС', icon: '🔬' },
  { value: 'web_scan', label: 'Веб', desc: 'OWASP ZAP baseline', icon: '🌐' },
  { value: 'host_scan', label: 'Глубокий', desc: 'Глубокий скан хоста', icon: '🧠' },
];

function riskColor(r: number | null): string {
  if (r === null) return '#64748b';
  if (r >= 7) return '#ef4444';
  if (r >= 4) return '#eab308';
  if (r >= 2) return '#3b82f6';
  return '#22c55e';
}

export default function NetworkMap({ onSelectDevice }: { onSelectDevice?: (d: NetworkDevice) => void }) {
  const [selected, setSelected] = useState<NetworkDevice | null>(null);
  const [scanProfile, setScanProfile] = useState('host_scan');
  const [scanStarted, setScanStarted] = useState(false);
  const [scanError, setScanError] = useState('');
  const [hovered, setHovered] = useState<string | null>(null);

  // Real assets from backend
  const { data: assetsData, isLoading } = useQuery({
    queryKey: ['assets', 'map'],
    queryFn: () => api.assets.list({ page: 1, limit: 100 }),
  });

  // Findings stats for risk computation
  const { data: findingsData } = useQuery({
    queryKey: ['findings', 'map'],
    queryFn: () => api.findings.list({ page: 1, limit: 200 }),
  });

  const devices: NetworkDevice[] = (assetsData?.items || []).map((a: any) => {
    const findings = (findingsData?.items || []).filter((f: any) => f.asset_id === a.id);
    const maxRisk = findings.reduce((m: number, f: any) => Math.max(m, f.risk_score || 0), 0);
    const crit = findings.filter((f: any) => ['critical', 'high'].includes(f.severity)).length;
    const type: any = a.ip_address === '192.168.3.1' ? 'router' : (a.hostname?.includes('switch') ? 'switch' : 'server');
    return {
      id: a.id,
      hostname: a.hostname || a.ip_address,
      ip: a.ip_address,
      mac: a.mac_address || undefined,
      os: a.os_guess || undefined,
      type,
      status: crit > 0 ? 'critical' : findings.length > 0 ? 'medium' : 'clean',
      ports: 0,
      findings: findings.length,
      risk: maxRisk,
      lastScan: a.last_seen ? new Date(a.last_seen).toLocaleString('ru-RU', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' }) : '—',
      services: [],
    };
  });

  const criticalCount = devices.filter(d => d.status === 'critical').length;
  const mediumCount = devices.filter(d => d.status === 'medium').length;
  const cleanCount = devices.filter(d => d.status === 'clean').length;

  const handleDeviceClick = (d: NetworkDevice) => {
    setSelected(d);
    setScanStarted(false);
    setScanError('');
    setScanProfile('host_scan');
    if (onSelectDevice) onSelectDevice(d);
  };

  const startScan = async () => {
    if (!selected) return;
    setScanError('');
    setScanStarted(true);
    try {
      await api.createScan({ target: selected.ip, scan_type: scanProfile });
    } catch (e: any) {
      setScanError(e.message || 'Не удалось создать скан');
      setScanStarted(false);
    }
  };

  if (isLoading) {
    return (
      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-16 text-center">
        <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mx-auto mb-4" />
        <p className="text-slate-500 text-sm">Загрузка карты сети...</p>
      </div>
    );
  }

  if (devices.length === 0) {
    return (
      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-16 text-center">
        <div className="text-4xl mb-4">🛰️</div>
        <h3 className="text-slate-200 font-semibold mb-2">Устройства не обнаружены</h3>
        <p className="text-slate-500 text-sm max-w-md mx-auto">
          Запустите сканирование подсети — XENO найдёт все активные устройства и построит карту.
        </p>
      </div>
    );
  }

  const router = devices.find(d => d.type === 'router') || devices[0];
  const sw = devices.find(d => d.type === 'switch');
  const rest = devices.filter(d => d.id !== router.id && d.id !== sw?.id);
  const cols = 4;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <Radio size={20} className="text-blue-400" />
            Карта сети
            <span className="text-xs font-normal text-slate-500 bg-slate-800/60 px-2 py-0.5 rounded-full font-mono">192.168.3.0/24</span>
          </h1>
          <div className="text-xs text-slate-500 mt-0.5 flex items-center gap-1.5">
            <Clock size={11} />
            Реальные данные из БД · обновлено {new Date().toLocaleString('ru-RU')}
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button className="flex items-center gap-1.5 bg-[#0f172a] border border-[#1f2937] hover:border-slate-600 text-slate-300 text-xs px-3 py-1.5 rounded-lg transition-colors">
            <Download size={12} /> Экспорт
          </button>
          <button className="flex items-center gap-1.5 bg-[#0f172a] border border-[#1f2937] hover:border-slate-600 text-slate-300 text-xs px-3 py-1.5 rounded-lg transition-colors">
            <Search size={12} /> Найти устройство
          </button>
        </div>
      </div>

      {/* Summary strip */}
      <div className="flex items-center gap-4 text-xs flex-wrap">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-full bg-[#22c55e]" />
          Чисто: <b className="text-slate-200">{cleanCount}</b>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-full bg-[#eab308]" />
          Внимание: <b className="text-slate-200">{mediumCount}</b>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-full bg-[#ef4444]" />
          Критично: <b className="text-slate-200">{criticalCount}</b>
        </span>
        <span className="flex items-center gap-1.5 text-slate-500">
          <ShieldCheck size={13} className="text-green-500" />
          Всего устройств: <b className="text-slate-200">{devices.length}</b>
        </span>
        <span className="ml-auto text-slate-500">Клик по устройству — детали и сканирование</span>
      </div>

      {/* Topology */}
      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-5 relative overflow-hidden">
        <div
          className="absolute inset-0 opacity-[0.04] pointer-events-none"
          style={{
            backgroundImage: 'linear-gradient(#475569 1px, transparent 1px), linear-gradient(90deg, #475569 1px, transparent 1px)',
            backgroundSize: '24px 24px',
          }}
        />
        <svg viewBox="0 0 900 560" className="w-full relative" style={{ minHeight: 480 }}>
          <defs>
            <linearGradient id="lineGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.5" />
              <stop offset="100%" stopColor="#334155" stopOpacity="0.3" />
            </linearGradient>
            <radialGradient id="routerGlow">
              <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.25" />
              <stop offset="100%" stopColor="#3b82f6" stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* Connections */}
          {rest.map((d, i) => {
            const col = i % cols;
            const row = Math.floor(i / cols);
            const x = 70 + col * 200;
            const y = 250 + row * 140;
            const isHovered = hovered === d.id;
            const controlOffset = (i % 2 === 0 ? -1 : 1) * 30;
            return (
              <g key={`conn-${d.id}`}>
                <path
                  d={`M450,170 C450,${190 + controlOffset} ${x + 63},${y - 30 + controlOffset} ${x + 63},${y - 22}`}
                  fill="none"
                  stroke={isHovered ? '#3b82f6' : '#2a3441'}
                  strokeWidth={isHovered ? 2 : 1.5}
                  opacity={isHovered ? 0.9 : 0.6}
                />
              </g>
            );
          })}

          {/* Router node */}
          <g
            onClick={() => handleDeviceClick(router)}
            onMouseEnter={() => setHovered('router')}
            onMouseLeave={() => setHovered(null)}
            className="cursor-pointer"
          >
            <circle cx={450} cy={70} r={42} fill="url(#routerGlow)" />
            <rect x={380} y={45} width={140} height={52} rx={12} fill="#1e293b" stroke={hovered === 'router' ? '#3b82f6' : '#334155'} strokeWidth="1.5" />
            <circle cx={526} cy={57} r={5} fill={STATUS_COLORS[router.status]} stroke="#0f172a" strokeWidth="2" />
            <text x={450} y={71} textAnchor="middle" fill="#e2e8f0" fontSize="13" fontWeight="600">Router</text>
            <text x={450} y={87} textAnchor="middle" fill="#64748b" fontSize="10" fontFamily="monospace">{router.ip}</text>
          </g>

          {/* Switch node */}
          {sw && (
            <g
              onClick={() => handleDeviceClick(sw)}
              onMouseEnter={() => setHovered('switch')}
              onMouseLeave={() => setHovered(null)}
              className="cursor-pointer"
            >
              <rect x={380} y={135} width={140} height={52} rx={12} fill="#1e293b" stroke={hovered === 'switch' ? '#3b82f6' : '#334155'} strokeWidth="1.5" />
              <circle cx={526} cy={147} r={5} fill={STATUS_COLORS[sw.status]} stroke="#0f172a" strokeWidth="2" />
              <text x={450} y={161} textAnchor="middle" fill="#e2e8f0" fontSize="13" fontWeight="600">Switch</text>
              <text x={450} y={177} textAnchor="middle" fill="#64748b" fontSize="10" fontFamily="monospace">{sw.ip}</text>
            </g>
          )}

          {/* Device nodes */}
          {rest.map((d, i) => {
            const col = i % cols;
            const row = Math.floor(i / cols);
            const x = 70 + col * 200;
            const y = 250 + row * 140;
            const isSelected = selected?.id === d.id;
            const isHovered = hovered === d.id;
            const Icon = TYPE_ICONS[d.type] || Server;
            const rc = riskColor(d.risk);

            return (
              <g
                key={d.id}
                onClick={() => handleDeviceClick(d)}
                onMouseEnter={() => setHovered(d.id)}
                onMouseLeave={() => setHovered(null)}
                className="cursor-pointer"
                transform={isHovered ? `translate(0,-3)` : undefined}
                style={{ transition: 'transform 0.15s' }}
              >
                {(isSelected || isHovered) && (
                  <rect x={x - 3} y={y - 3} width={133} height={80} rx={14} fill="none" stroke="#3b82f6" strokeWidth="1.5" strokeDasharray={isSelected ? undefined : '5 3'} opacity={isSelected ? 1 : 0.6} />
                )}
                <rect x={x} y={y} width={127} height={74} rx={12} fill={STATUS_BG[d.status]} stroke={isSelected ? '#3b82f6' : '#263042'} strokeWidth="1.5" />
                <rect x={x} y={y} width={127} height={74} rx={12} fill="#16202f" opacity="0.85" />
                <circle cx={x + 110} cy={y + 14} r={5} fill={STATUS_COLORS[d.status]} stroke="#0f172a" strokeWidth="2" />
                <g transform={`translate(${x + 14}, ${y + 12})`}>
                  <rect width={22} height={22} rx={6} fill="#1e293b" />
                  <Icon size={13} color={STATUS_COLORS[d.status]} x={4.5} y={4.5} />
                </g>
                <text x={x + 42} y={y + 18} fill="#e2e8f0" fontSize="11.5" fontWeight="600" fontFamily="monospace">
                  {d.hostname.length > 14 ? d.hostname.slice(0, 13) + '…' : d.hostname}
                </text>
                <text x={x + 42} y={y + 32} fill="#64748b" fontSize="10" fontFamily="monospace">{d.ip}</text>
                <line x1={x + 8} y1={y + 42} x2={x + 119} y2={y + 42} stroke="#1e293b" strokeWidth="1" />
                <text x={x + 10} y={y + 58} fill="#64748b" fontSize="9.5">{d.findings} находок</text>
                <text x={x + 78} y={y + 58} fill={rc} fontSize="10.5" fontWeight="700">риск {d.risk !== null ? d.risk.toFixed(1) : '—'}</text>
                <text x={x + 10} y={y + 70} fill="#3f4a5c" fontSize="8.5">{d.lastScan}</text>
              </g>
            );
          })}

          {/* Single-device mode (no rest) */}
          {rest.length === 0 && (
            <text x={450} y={260} textAnchor="middle" fill="#475569" fontSize="13">
              Других устройств в подсети не обнаружено
            </text>
          )}
        </svg>
      </div>

      {/* Device Detail Panel */}
      {selected && (
        <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl overflow-hidden">
          <div className="flex items-center justify-between px-5 py-3 border-b border-[#1f2937] bg-[#111c2e]">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-[#1e293b] flex items-center justify-center">
                {(() => { const Icon = TYPE_ICONS[selected.type] || Server; return <Icon size={16} className="text-blue-400" />; })()}
              </div>
              <div>
                <div className="font-semibold text-sm">{selected.hostname}</div>
                <div className="text-[11px] text-slate-500 font-mono">{selected.ip}{selected.mac ? ` · ${selected.mac}` : ''}</div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-full" style={{ background: STATUS_BG[selected.status], color: STATUS_COLORS[selected.status] }}>
                <span className="w-1.5 h-1.5 rounded-full" style={{ background: STATUS_COLORS[selected.status] }} />
                {STATUS_LABELS[selected.status]}
              </span>
              <button onClick={() => setSelected(null)} className="text-slate-500 hover:text-slate-300">
                <X size={16} />
              </button>
            </div>
          </div>

          <div className="p-5">
            <div className="grid grid-cols-5 gap-3 mb-5">
              <div className="bg-[#0b1322] rounded-lg p-3 text-center">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">ОС</div>
                <div className="text-[13px] font-medium text-slate-200">{selected.os || '—'}</div>
              </div>
              <div className="bg-[#0b1322] rounded-lg p-3 text-center">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">Тип</div>
                <div className="text-[13px] font-medium text-slate-200">{selected.type === 'server' ? 'Сервер' : selected.type === 'router' ? 'Роутер' : selected.type === 'switch' ? 'Коммутатор' : 'Устройство'}</div>
              </div>
              <div className="bg-[#0b1322] rounded-lg p-3 text-center">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">Находок</div>
                <div className="text-[13px] font-medium" style={{ color: riskColor(selected.risk) }}>{selected.findings}</div>
              </div>
              <div className="bg-[#0b1322] rounded-lg p-3 text-center">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">Риск</div>
                <div className="text-lg font-bold" style={{ color: riskColor(selected.risk) }}>{selected.risk !== null ? selected.risk.toFixed(1) : '—'}</div>
              </div>
              <div className="bg-[#0b1322] rounded-lg p-3 text-center">
                <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">Последний скан</div>
                <div className="text-[13px] font-medium text-slate-200">{selected.lastScan}</div>
              </div>
            </div>

            {/* Scan control */}
            <div className="flex items-center gap-3 flex-wrap">
              <div className="flex items-center gap-2 flex-wrap">
                {SCAN_PROFILES.map(p => (
                  <button
                    key={p.value}
                    onClick={() => setScanProfile(p.value)}
                    title={p.desc}
                    className={`flex items-center gap-1.5 text-xs px-3 py-2 rounded-lg border transition-colors ${
                      scanProfile === p.value
                        ? 'bg-blue-600/20 border-blue-500 text-blue-300'
                        : 'bg-[#0b1322] border-[#1e293b] text-slate-400 hover:border-slate-600 hover:text-slate-200'
                    }`}
                  >
                    <span>{p.icon}</span> {p.label}
                  </button>
                ))}
              </div>
              <button
                onClick={startScan}
                disabled={scanStarted}
                className="flex items-center gap-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 disabled:cursor-wait text-white px-5 py-2 rounded-lg text-sm font-medium transition-colors ml-auto"
              >
                <Play size={14} /> {scanStarted ? 'Скан создан...' : 'Сканировать'}
              </button>
            </div>

            {scanError && (
              <div className="mt-4 flex items-center gap-2 bg-red-900/30 border border-red-800 rounded-lg px-4 py-3 text-red-400 text-sm">
                <AlertTriangle size={14} /> {scanError}
              </div>
            )}

            {scanStarted && !scanError && (
              <div className="mt-4 bg-[#0b1322] border border-blue-900/40 rounded-lg p-4">
                <div className="text-sm text-blue-400 mb-2 flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-blue-400 animate-pulse" />
                  Скан поставлен в очередь: {selected.hostname} — {SCAN_PROFILES.find(p => p.value === scanProfile)?.label}
                </div>
                <div className="text-xs text-slate-500 font-mono">
                  Статус отслеживается на странице «Сканирование». Nmap → Nuclei → Trivy.
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
