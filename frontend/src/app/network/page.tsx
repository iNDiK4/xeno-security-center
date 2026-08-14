"use client";

import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import NetworkMap from '@/components/NetworkMap';
import { ShieldAlert, Server, Activity, Radar } from 'lucide-react';

export default function NetworkPage() {
  const { data: assetsData } = useQuery({
    queryKey: ['network', 'assets'],
    queryFn: () => api.assets.list({ page: 1, limit: 100 }),
  });
  const { data: findingsData } = useQuery({
    queryKey: ['network', 'findings'],
    queryFn: () => api.findings.list({ page: 1, limit: 200 }),
  });
  const { data: scansData } = useQuery({
    queryKey: ['network', 'scans'],
    queryFn: () => api.scans.list({ page: 1, limit: 10 }),
  });

  const totalAssets = assetsData?.total ?? 0;
  const totalFindings = findingsData?.total ?? 0;
  const criticalFindings = (findingsData?.items || []).filter((f: any) => f.severity === 'critical').length;
  const runningScans = (scansData?.items || []).filter((s: any) => s.status === 'running').length;

  return (
    <div className="space-y-4">
      {/* KPI cards */}
      <div className="grid grid-cols-4 gap-3">
        <div className="rounded-xl border border-[#1f2937] bg-[#0d1220] p-4">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <Server size={14} className="text-blue-400" /> Активы
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{totalAssets}</div>
        </div>
        <div className="rounded-xl border border-[#1f2937] bg-[#0d1220] p-4">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <ShieldAlert size={14} className="text-orange-400" /> Уязвимости
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{totalFindings}</div>
          <div className="text-[11px] text-red-400">{criticalFindings} критичных</div>
        </div>
        <div className="rounded-xl border border-[#1f2937] bg-[#0d1220] p-4">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <Radar size={14} className="text-green-400" /> Сканы идут
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{runningScans}</div>
        </div>
        <div className="rounded-xl border border-[#1f2937] bg-[#0d1220] p-4">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <Activity size={14} className="text-purple-400" /> Мониторинг
          </div>
          <div className="mt-2 text-2xl font-bold text-green-400">Активен</div>
        </div>
      </div>

      {/* Topology */}
      <NetworkMap />
    </div>
  );
}
