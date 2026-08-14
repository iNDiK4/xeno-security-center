"use client";

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { Search } from 'lucide-react';

export default function AssetsPage() {
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<any>(null);

  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ['assets', search],
    queryFn: () => api.assets.list({ search: search || undefined, page: 1, limit: 100 }),
  });

  const { data: findingsData } = useQuery({
    queryKey: ['assets-findings'],
    queryFn: () => api.findings.list({ page: 1, limit: 300 }),
  });

  const assets = (data?.items || []) as any[];
  const findings = (findingsData?.items || []) as any[];

  const findingsByAsset = (assetId: string) =>
    findings.filter(f => f.asset_id === assetId);

  const maxRisk = (assetId: string) => {
    const fs = findingsByAsset(assetId);
    return fs.reduce((m, f) => Math.max(m, f.risk_score || 0), 0);
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold">Активы</h1>
        <span className="text-xs text-slate-500">Всего: {data?.total ?? 0}</span>
      </div>

      {/* Search */}
      <div className="relative max-w-md">
        <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
        <input
          type="text"
          value={search}
          onChange={e => setSearch(e.target.value)}
          placeholder="Поиск по IP, hostname, MAC..."
          className="w-full bg-[#0f172a] border border-[#1f2937] rounded-lg pl-9 pr-4 py-2 text-sm focus:outline-none focus:border-blue-500 transition-colors"
        />
      </div>

      {isLoading && (
        <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-12 text-center">
          <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mx-auto mb-4" />
          <p className="text-slate-500 text-sm">Загрузка активов...</p>
        </div>
      )}

      {isError && (
        <div className="bg-red-900/20 border border-red-800 rounded-xl p-8 text-center">
          <p className="text-red-400 text-sm mb-3">Не удалось загрузить активы</p>
          <button onClick={() => refetch()} className="px-4 py-2 bg-red-600/30 text-red-300 rounded-lg text-sm">Повторить</button>
        </div>
      )}

      {!isLoading && !isError && assets.length === 0 && (
        <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-12 text-center">
          <div className="text-4xl mb-4">🗄️</div>
          <h3 className="text-slate-200 font-semibold mb-2">Активов пока нет</h3>
          <p className="text-slate-500 text-sm">Запустите сканирование подсети — найденные устройства появятся здесь.</p>
        </div>
      )}

      {!isLoading && !isError && assets.length > 0 && (
        <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-[#1f2937]">
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase">Hostname</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase">IP</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase">MAC</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase">ОС</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase">Находок</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase">Риск</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase">Последний скан</th>
              </tr>
            </thead>
            <tbody>
              {assets.map(a => {
                const fs = findingsByAsset(a.id);
                const risk = maxRisk(a.id);
                return (
                  <tr
                    key={a.id}
                    onClick={() => setSelected(a)}
                    className="border-b border-[#1f2937] hover:bg-[#111827] cursor-pointer transition-colors"
                  >
                    <td className="px-4 py-3 text-slate-200 font-medium">{a.hostname || '—'}</td>
                    <td className="px-4 py-3 font-mono text-blue-400">{a.ip_address}</td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-500">{a.mac_address || '—'}</td>
                    <td className="px-4 py-3 text-xs text-slate-400">{a.os_guess || '—'}</td>
                    <td className="px-4 py-3 font-mono">{fs.length}</td>
                    <td className="px-4 py-3 font-mono font-bold" style={{ color: risk >= 7 ? '#ef4444' : risk >= 4 ? '#eab308' : risk > 0 ? '#3b82f6' : '#22c55e' }}>
                      {risk > 0 ? risk.toFixed(1) : '0'}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-500">
                      {a.last_seen ? new Date(a.last_seen).toLocaleString('ru-RU') : '—'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Detail panel */}
      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-6" onClick={() => setSelected(null)}>
          <div className="bg-[#0f172a] border border-slate-700 rounded-2xl w-full max-w-2xl max-h-[85vh] overflow-y-auto shadow-2xl" onClick={e => e.stopPropagation()}>
            <div className="p-6 border-b border-slate-800">
              <div className="flex items-start justify-between">
                <div>
                  <h2 className="text-lg font-bold">{selected.hostname || selected.ip_address}</h2>
                  <div className="text-sm text-slate-400 font-mono mt-1">
                    {selected.ip_address}
                    {selected.mac_address && <> · {selected.mac_address}</>}
                  </div>
                  {selected.os_guess && <div className="text-xs text-slate-500 mt-1">ОС: {selected.os_guess}</div>}
                  {selected.os_cpe && <div className="text-xs text-green-500/60 font-mono mt-0.5">CPE: {selected.os_cpe}</div>}
                </div>
                <button onClick={() => setSelected(null)} className="text-slate-500 hover:text-slate-300 text-xl">✕</button>
              </div>
            </div>
            <div className="p-6">
              <div className="text-xs text-slate-500 uppercase tracking-wide mb-3">Находки на активе ({findingsByAsset(selected.id).length})</div>
              {findingsByAsset(selected.id).length === 0 ? (
                <p className="text-sm text-slate-500">Находок не обнаружено.</p>
              ) : (
                <div className="space-y-2">
                  {findingsByAsset(selected.id).map((f: any) => (
                    <div key={f.id} className="bg-[#0b1322] border border-[#1e293b] rounded-lg px-4 py-3 flex items-center justify-between gap-3">
                      <div className="text-sm text-slate-200">{f.title}</div>
                      <div className="flex items-center gap-3 shrink-0">
                        {f.cve_ids?.length > 0 && (
                          <a href={`https://nvd.nist.gov/vuln/detail/${f.cve_ids[0]}`} target="_blank" rel="noopener noreferrer" className="font-mono text-xs text-yellow-400 hover:underline">
                            {f.cve_ids[0]}
                          </a>
                        )}
                        <span className="text-xs text-slate-500">{f.scanner_engine}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
