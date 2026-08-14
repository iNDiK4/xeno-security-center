"use client";

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Bell, Search, ShieldCheck } from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';

export default function TopBar() {
  const router = useRouter();
  const [query, setQuery] = useState('');

  const { data: findingsData } = useQuery({
    queryKey: ['topbar', 'findings'],
    queryFn: () => api.findings.list({ page: 1, limit: 1 }),
    refetchInterval: 30000,
  });

  const { data: scansData } = useQuery({
    queryKey: ['topbar', 'scans'],
    queryFn: () => api.scans.list({ page: 1, limit: 1 }),
    refetchInterval: 15000,
  });

  const criticalCount = (findingsData as any)?.total ?? 0;
  const runningScans = (scansData?.items || []).filter((s: any) => s.status === 'running').length;

  const submitSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = query.trim();
    if (!q) return;
    if (/^\d{1,3}(\.\d{1,3}){3}/.test(q)) {
      router.push(`/assets?q=${encodeURIComponent(q)}`);
    } else if (/^CVE-\d{4}-\d+$/i.test(q)) {
      router.push(`/tools?cve=${encodeURIComponent(q.toUpperCase())}`);
    } else {
      router.push(`/assets?q=${encodeURIComponent(q)}`);
    }
  };

  return (
    <header className="flex h-14 shrink-0 items-center gap-4 border-b border-[#1f2937] bg-[#0d1220] px-4">
      {/* Logo */}
      <div className="flex items-center gap-2.5">
        <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-600">
          <ShieldCheck size={18} className="text-white" />
        </div>
        <div className="leading-tight">
          <div className="text-sm font-bold text-white tracking-wide">XENO Security</div>
          <div className="text-[10px] text-[#6b7280]">платформа сканирования</div>
        </div>
      </div>

      {/* Search */}
      <form onSubmit={submitSearch} className="relative flex-1 max-w-xl mx-auto">
        <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#4b5563]" />
        <input
          type="text"
          value={query}
          onChange={e => setQuery(e.target.value)}
          placeholder="Поиск: IP-адрес, CVE-ID, хост..."
          className="w-full rounded-lg border border-[#1f2937] bg-[#0b0f19] py-2 pl-9 pr-4 text-sm text-slate-200 placeholder-[#4b5563] focus:border-blue-500 focus:outline-none"
        />
      </form>

      {/* Right */}
      <div className="flex items-center gap-3">
        {runningScans > 0 && (
          <span className="flex items-center gap-1.5 rounded-full border border-blue-500/40 bg-blue-500/10 px-2.5 py-1 text-[11px] text-blue-300">
            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-blue-400" />
            {runningScans} скан(ов) идёт
          </span>
        )}
        <button className="relative rounded-lg border border-[#1f2937] bg-[#0b0f19] p-2 text-[#9ca3af] hover:text-slate-200">
          <Bell size={16} />
          {criticalCount > 0 && (
            <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-500 px-1 text-[9px] font-bold text-white">
              {criticalCount > 99 ? '99+' : criticalCount}
            </span>
          )}
        </button>
        <div className="flex items-center gap-1.5 rounded-full border border-[#1f2937] bg-[#0b0f19] px-3 py-1.5 text-[11px] text-[#9ca3af]">
          <span className="h-2 w-2 rounded-full bg-[#22c55e]" />
          Система OK
        </div>
      </div>
    </header>
  );
}
