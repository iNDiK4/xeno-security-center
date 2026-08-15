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
    queryFn: () => api.findings.list({ page: 1, limit: 1 }),
  });
  const { data: criticalData } = useQuery({
    queryKey: ['network', 'critical-findings'],
    queryFn: () => api.findings.list({ severity: 'critical', page: 1, limit: 1 }),
  });
  const { data: scansData } = useQuery({
    queryKey: ['network', 'scans'],
    queryFn: () => api.scans.list({ page: 1, limit: 1, status: 'running' }),
  });

  const totalAssets = assetsData?.total ?? 0;
  const totalFindings = findingsData?.total ?? 0;
  const criticalFindings = criticalData?.total ?? 0;
  const runningScans = scansData?.total ?? 0;

  return (
    <div className="mx-auto max-w-[1680px] space-y-5">
      <header><div className="eyebrow">Infrastructure topology</div><h1>Карта инфраструктуры</h1><p>Связи между обнаруженными активами, открытыми сервисами и рисками.</p></header>
      {/* KPI cards */}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="metric-card">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <Server size={14} className="text-blue-400" /> Активы
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{totalAssets}</div>
        </div>
        <div className="metric-card">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <ShieldAlert size={14} className="text-orange-400" /> Уязвимости
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{totalFindings}</div>
          <div className="text-[11px] text-red-400">{criticalFindings} критичных</div>
        </div>
        <div className="metric-card">
          <div className="flex items-center gap-2 text-[11px] text-[#6b7280] uppercase tracking-wider">
            <Radar size={14} className="text-green-400" /> Сканы идут
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{runningScans}</div>
        </div>
        <div className="metric-card">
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
