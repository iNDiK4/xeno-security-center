"use client";

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api, securitySettings } from '@/lib/api';
import { Activity, Server, ShieldAlert, Radar, Radio, Database, HardDrive } from 'lucide-react';

export default function MonitoringPage() {
  const [monitoring, setMonitoring] = useState(true);

  const { data: scansData } = useQuery({
    queryKey: ['monitor', 'scans'],
    queryFn: () => api.scans.list({ page: 1, limit: 10 }),
    refetchInterval: monitoring ? 10000 : undefined,
  });

  const { data: findingsData } = useQuery({
    queryKey: ['monitor', 'findings'],
    queryFn: () => api.findings.list({ page: 1, limit: 20 }),
    refetchInterval: monitoring ? 15000 : undefined,
  });

  const { data: assetsData } = useQuery({
    queryKey: ['monitor', 'assets'],
    queryFn: () => api.assets.list({ page: 1, limit: 50 }),
    refetchInterval: monitoring ? 30000 : undefined,
  });
  const {data:health}=useQuery<any>({queryKey:['system-health'],queryFn:securitySettings.systemHealth,refetchInterval:30000});

  const scans = (scansData?.items || []) as any[];
  const findings = (findingsData?.items || []) as any[];
  const assets = (assetsData?.items || []) as any[];

  const criticalFindings = findings.filter(f => f.severity === 'critical').length;
  const runningScans = scans.filter(s => s.status === 'running').length;

  // Event timeline: mix of recent scans + findings
  const events = [
    ...scans.map((s: any) => ({
      id: `scan-${s.id}`,
      type: 'scan',
      title: `Скан ${s.target}`,
      detail: s.status === 'completed' ? `Завершён: ${s.findings_count} находок` :
             s.status === 'running' ? 'Выполняется...' :
             s.status === 'failed' ? 'Ошибка' : 'Ожидает',
      time: s.created_at,
    })),
    ...findings.slice(0, 10).map((f: any) => ({
      id: `finding-${f.id}`,
      type: 'finding',
      title: f.title,
      detail: `${f.scanner_engine}${f.cve_ids?.length ? ' · ' + f.cve_ids[0] : ''}`,
      time: f.created_at,
    })),
  ]
    .sort((a, b) => new Date(b.time).getTime() - new Date(a.time).getTime())
    .slice(0, 20);

  const typeIcon = (t: string) => {
    if (t === 'scan') return <Radar size={14} className="text-blue-400" />;
    return <ShieldAlert size={14} className="text-orange-400" />;
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold flex items-center gap-2">
          <Activity size={20} className="text-blue-400" />
          Непрерывный мониторинг
        </h1>
        <button
          onClick={() => setMonitoring(v => !v)}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
            monitoring
              ? 'bg-green-600/20 border border-green-500/50 text-green-400'
              : 'bg-[#0f172a] border border-[#1f2937] text-slate-400'
          }`}
        >
          <span className={`w-2 h-2 rounded-full ${monitoring ? 'bg-green-400 animate-pulse' : 'bg-slate-500'}`} />
          {monitoring ? 'Мониторинг активен' : 'Мониторинг выключен'}
        </button>
      </div>

      {/* Summary cards */}
      <div className="rounded-xl border border-[#1f2937] bg-[#0d1220] p-4"><div className="mb-3 flex items-center justify-between"><h2 className="flex items-center gap-2 font-semibold"><Database size={17} className="text-cyan-400"/>Состояние платформы</h2><span className={`rounded-full px-2 py-1 text-xs ${health?.status==='ok'?'bg-emerald-950 text-emerald-400':health?.status==='degraded'?'bg-amber-950 text-amber-400':'bg-red-950 text-red-400'}`}>{health?.status||'проверка'}</span></div><div className="grid gap-2 md:grid-cols-3 lg:grid-cols-6">{Object.entries(health?.checks||{}).map(([name,value]:any)=><div key={name} className="rounded-lg border border-slate-800 p-3"><div className="flex items-center gap-1 text-xs text-slate-500"><HardDrive size={12}/>{name}</div><b className={`mt-1 block text-sm ${value.status==='ok'?'text-emerald-400':value.status==='disabled'?'text-slate-500':'text-amber-400'}`}>{value.status}</b>{value.age_hours!=null&&<span className="text-[10px] text-slate-500">{value.age_hours} ч назад</span>}</div>)}</div></div>
      <div className="grid grid-cols-4 gap-3">
        <div className="rounded-xl border border-[#1f2937] bg-[#0d1220] p-4">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <Server size={14} className="text-blue-400" /> Устройства
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{assets.length}</div>
          <div className="text-[11px] text-slate-500">в БД</div>
        </div>
        <div className="rounded-xl border border-[#1f2937] bg-[#0d1220] p-4">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <Radar size={14} className="text-blue-400" /> Сканы идут
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{runningScans}</div>
          <div className="text-[11px] text-slate-500">сейчас</div>
        </div>
        <div className="rounded-xl border border-[#1f2937] bg-[#0d1220] p-4">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <ShieldAlert size={14} className="text-orange-400" /> Критичных
          </div>
          <div className="mt-2 text-2xl font-bold text-red-400">{criticalFindings}</div>
          <div className="text-[11px] text-slate-500">находок</div>
        </div>
        <div className="rounded-xl border border-[#1f2937] bg-[#0d1220] p-4">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <Radio size={14} className="text-green-400" /> Подсеть
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">/24</div>
          <div className="text-[11px] text-slate-500">192.168.3.0</div>
        </div>
      </div>

      {/* Event timeline */}
      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1f2937]">
          <h2 className="font-semibold">Лента событий</h2>
        </div>
        {events.length === 0 ? (
          <div className="p-8 text-center text-slate-500 text-sm">
            Событий пока нет — запустите скан, чтобы мониторинг начал собирать данные
          </div>
        ) : (
          <div className="divide-y divide-[#1f2937]">
            {events.map(ev => (
              <div key={ev.id} className="px-6 py-3 flex items-center gap-3 hover:bg-[#111827] transition-colors">
                <div className="w-8 h-8 rounded-lg bg-[#0b1322] border border-[#1e293b] flex items-center justify-center shrink-0">
                  {typeIcon(ev.type)}
                </div>
                <div className="flex-1 min-w-0">
                  <div className="text-sm text-slate-200 truncate">{ev.title}</div>
                  <div className="text-xs text-slate-500 truncate">{ev.detail}</div>
                </div>
                <div className="text-xs text-slate-500 font-mono shrink-0">
                  {new Date(ev.time).toLocaleString('ru-RU', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' })}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
