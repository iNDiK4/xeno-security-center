"use client";

import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import { ArrowLeft } from 'lucide-react';
import SeverityBadge from '@/components/SeverityBadge';

const STATUS_LABELS: Record<string, string> = {
  pending: 'Ожидает',
  running: 'Выполняется',
  completed: 'Готов',
  failed: 'Ошибка',
  cancelled: 'Отменён',
};

export default function ScanDetailPage() {
  const params = useParams();
  const scanId = params?.id as string;

  const { data: scan, isLoading, isError } = useQuery({
    queryKey: ['scan', scanId],
    queryFn: () => api.scans.get(scanId),
    refetchInterval: 5000,
  });

  const { data: findingsData } = useQuery({
    queryKey: ['scan-findings', scanId],
    queryFn: () => api.findings.list({ scan_id: scanId, page: 1, limit: 100 }),
  });
  const {data:execution}=useQuery({queryKey:['scan-execution',scanId],queryFn:()=>api.scans.execution(scanId),refetchInterval:5000});

  const { data: assetsData } = useQuery({
    queryKey: ['assets', 'all'],
    queryFn: () => api.assets.list({ page: 1, limit: 200 }),
  });

  const assetsMap = new Map<string, any>();
  (assetsData?.items || []).forEach((a: any) => assetsMap.set(a.id, a));

  if (isLoading) {
    return (
      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-12 text-center">
        <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mx-auto mb-4" />
        <p className="text-slate-500 text-sm">Загрузка скана...</p>
      </div>
    );
  }

  if (isError || !scan) {
    return (
      <div className="bg-red-900/20 border border-red-800 rounded-xl p-8 text-center">
        <p className="text-red-400 text-sm">Скан не найден</p>
        <Link href="/scans" className="inline-block mt-4 text-blue-400 text-sm hover:underline">← К списку сканов</Link>
      </div>
    );
  }

  const findings = (findingsData?.items || []) as any[];

  return (
    <div className="space-y-6">
      <Link href="/scans" className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200">
        <ArrowLeft size={14} /> К списку сканов
      </Link>

      {/* Header */}
      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-6">
        <div className="flex items-start justify-between flex-wrap gap-4">
          <div>
            <div className="flex items-center gap-3">
              <h1 className="text-xl font-bold font-mono">{scan.target}</h1>
              <span className={`px-2.5 py-1 rounded-full text-xs font-medium text-white ${
                scan.status === 'completed' ? 'bg-green-500' :
                scan.status === 'running' ? 'bg-blue-500 animate-pulse' :
                scan.status === 'failed' ? 'bg-red-500' :
                scan.status === 'cancelled' ? 'bg-slate-600' : 'bg-slate-500'
              }`}>
                {STATUS_LABELS[scan.status] || scan.status}
              </span>
            </div>
            <div className="text-xs text-slate-500 mt-1">
              Тип: <span className="text-slate-300">{scan.scan_type}</span>
              {' · '}Создан: <span className="text-slate-300">{new Date(scan.created_at).toLocaleString('ru-RU')}</span>
              {scan.completed_at && <> · Завершён: <span className="text-slate-300">{new Date(scan.completed_at).toLocaleString('ru-RU')}</span></>}
            </div>
          </div>
          <div className="text-right">
            <div className="text-3xl font-bold text-slate-100">{findings.length}</div>
            <div className="text-xs text-slate-500">находок</div>
          </div>
        </div>

        {scan.error_message && (
          <div className="mt-4 bg-red-900/20 border border-red-800 rounded-lg px-4 py-3 text-red-400 text-sm">
            Ошибка: {scan.error_message}
          </div>
        )}

        {scan.status === 'running' && (
          <div className="mt-4">
            <div className="flex items-center gap-2 text-sm text-blue-400 mb-2">
              <span className="w-2 h-2 rounded-full bg-blue-400 animate-pulse" />
              {scan.phase||'Скан выполняется'} · {scan.progress||0}%
            </div>
            <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
              <div className="h-full bg-blue-500 rounded-full transition-all" style={{ width: `${scan.progress||0}%` }} />
            </div>
          </div>
        )}
      </div>

      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between"><h2 className="font-semibold">Конвейер и покрытие</h2><span className="text-xs text-slate-500">{execution?.coverage?.completed||0}/{execution?.coverage?.engines_total||0} движков завершено</span></div>
        <div className="grid gap-2 md:grid-cols-2">{(execution?.engines||[]).map((run:any)=><div key={run.id} className="rounded-lg border border-[#263247] bg-[#0b1322] p-3"><div className="flex justify-between"><span className="font-mono text-sm text-cyan-300">{run.engine}</span><span className={`text-xs ${run.status==='completed'?'text-emerald-400':run.status==='failed'?'text-red-400':run.status==='skipped'?'text-yellow-400':'text-blue-400'}`}>{run.status}</span></div><div className="mt-1 text-xs text-slate-500">Находок: {run.findings} · прогресс {run.progress}%</div>{run.error&&<div className="mt-2 text-xs text-yellow-300">{run.error}</div>}</div>)}</div>
        {(execution?.artifacts||[]).length>0&&<div><div className="mb-2 text-xs uppercase tracking-wider text-slate-500">Проверяемые артефакты</div><div className="space-y-2">{execution.artifacts.map((a:any)=><a key={a.id} href={`/api/scans/${scanId}/artifacts/${a.id}`} className="flex justify-between rounded border border-[#263247] px-3 py-2 text-sm hover:border-cyan-700"><span>{a.engine} · {a.filename}</span><span className="font-mono text-xs text-slate-500">{a.sha256.slice(0,12)}… · {a.size_bytes} B</span></a>)}</div></div>}
      </div>

      {/* Findings */}
      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-[#1f2937]">
          <h2 className="font-semibold">Находки скана</h2>
        </div>
        {findings.length === 0 ? (
          <div className="p-8 text-center text-slate-500 text-sm">
            {scan.status === 'completed' ? 'Находок не обнаружено' : 'Находки появятся после завершения'}
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-[#1f2937]">
                <th className="text-left px-6 py-3 text-xs font-medium text-slate-500 uppercase">Критичность</th>
                <th className="text-left px-6 py-3 text-xs font-medium text-slate-500 uppercase">Уязвимость</th>
                <th className="text-left px-6 py-3 text-xs font-medium text-slate-500 uppercase">CVE</th>
                <th className="text-left px-6 py-3 text-xs font-medium text-slate-500 uppercase">Актив</th>
                <th className="text-left px-6 py-3 text-xs font-medium text-slate-500 uppercase">Риск</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f: any) => {
                const asset = f.asset_id ? assetsMap.get(f.asset_id) : null;
                return (
                  <tr key={f.id} className="border-b border-[#1f2937] hover:bg-[#111827]">
                    <td className="px-6 py-3"><SeverityBadge severity={f.severity} /></td>
                    <td className="px-6 py-3 text-slate-200">{f.title}</td>
                    <td className="px-6 py-3">
                      {f.cve_ids?.length ? (
                        <a href={`https://nvd.nist.gov/vuln/detail/${f.cve_ids[0]}`} target="_blank" rel="noopener noreferrer" className="font-mono text-xs text-yellow-400 hover:underline">
                          {f.cve_ids[0]}
                        </a>
                      ) : <span className="text-slate-600">—</span>}
                    </td>
                    <td className="px-6 py-3 text-xs text-slate-400 font-mono">
                      {asset ? `${asset.hostname || ''} ${asset.ip_address || ''}` : '—'}
                    </td>
                    <td className="px-6 py-3 font-mono text-slate-200">{f.risk_score?.toFixed(1) ?? '—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
