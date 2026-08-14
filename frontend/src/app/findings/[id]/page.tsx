"use client";

import { useQuery } from '@tanstack/react-query';
import { api, riskExceptions } from '@/lib/api';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import { useState } from 'react';
import { ArrowLeft, Brain, RefreshCw } from 'lucide-react';
import SeverityBadge from '@/components/SeverityBadge';

export default function FindingDetailPage() {
  const params = useParams();
  const findingId = params?.id as string;
  const [explanation, setExplanation] = useState<string | null>(null);
  const [explaining, setExplaining] = useState(false);
  const [explainError, setExplainError] = useState('');
  const [revalidation, setRevalidation] = useState('');
  const [riskForm,setRiskForm]=useState({reason:'',expires_at:''});
  const [riskMessage,setRiskMessage]=useState('');

  const { data: finding, isLoading, isError } = useQuery({
    queryKey: ['finding', findingId],
    queryFn: () => api.findings.get(findingId),
  });

  const { data: assetsData } = useQuery({
    queryKey: ['assets', 'all'],
    queryFn: () => api.assets.list({ page: 1, limit: 200 }),
  });

  const requestAI = async () => {
    if (!finding) return;
    setExplaining(true);
    setExplainError('');
    setExplanation(null);
    try {
      const res = await api.findings.explain(finding.id);
      setExplanation(res.explanation);
    } catch (e: any) {
      setExplainError(e.message || 'AI недоступен');
    } finally {
      setExplaining(false);
    }
  };

  if (isLoading) {
    return (
      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-12 text-center">
        <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mx-auto mb-4" />
        <p className="text-slate-500 text-sm">Загрузка...</p>
      </div>
    );
  }

  if (isError || !finding) {
    return (
      <div className="bg-red-900/20 border border-red-800 rounded-xl p-8 text-center">
        <p className="text-red-400 text-sm">Находка не найдена</p>
        <Link href="/findings" className="inline-block mt-4 text-blue-400 text-sm hover:underline">← К уязвимостям</Link>
      </div>
    );
  }

  const asset = (assetsData?.items || []).find((a: any) => a.id === finding.asset_id);
  const cveIds: string[] = finding.cve_ids || [];
  const startRevalidation=async()=>{setRevalidation('Запуск проверки…');try{const r=await api.findings.revalidate(finding.id);setRevalidation(`Проверка запущена: ${r.scan_id}`)}catch(e:any){setRevalidation(e.message)}};
  const requestRiskException=async(e:React.FormEvent)=>{e.preventDefault();setRiskMessage('Отправка…');try{await riskExceptions.create({finding_id:finding.id,reason:riskForm.reason,expires_at:new Date(riskForm.expires_at).toISOString()});setRiskMessage('Запрос передан администратору на согласование');setRiskForm({reason:'',expires_at:''})}catch(err:any){setRiskMessage(err.message)}};

  return (
    <div className="space-y-6">
      <Link href="/findings" className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200">
        <ArrowLeft size={14} /> К уязвимостям
      </Link>

      <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-6">
        <div className="flex items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-3 mb-2">
              <SeverityBadge severity={finding.severity} large />
              {cveIds.map(cve => (
                <a key={cve} href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noopener noreferrer" className="font-mono text-sm text-yellow-400 hover:underline">
                  {cve} ↗
                </a>
              ))}
            </div>
            <h1 className="text-xl font-bold">{finding.title}</h1>
            <div className="text-xs text-slate-500 mt-2">
              {asset ? `${asset.hostname || ''} · ${asset.ip_address}` : ''}
              {finding.scanner_engine && <> · {finding.scanner_engine}</>}
              {finding.created_at && <> · {new Date(finding.created_at).toLocaleString('ru-RU')}</>}
            </div>
            <div className="mt-3 flex items-center gap-3"><span className="rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-300">Статус: {finding.status}</span><span className="rounded-md border border-slate-700 px-2 py-1 text-xs text-slate-300">Проверка: {finding.verification_status}</span>{['resolved','fixed'].includes(finding.status)&&<button onClick={startRevalidation} className="flex items-center gap-1.5 rounded-md border border-cyan-700 bg-cyan-950/30 px-3 py-1 text-xs text-cyan-300"><RefreshCw size={13}/>Перепроверить исправление</button>}</div>
            {revalidation&&<p className="mt-2 text-xs text-cyan-300">{revalidation}</p>}
          </div>
        </div>

        {/* Metrics */}
        <div className="grid grid-cols-4 gap-3 mt-6">
          <div className="bg-[#0b1322] rounded-xl p-4 text-center">
            <div className="text-[11px] text-slate-500 uppercase">CVSS</div>
            <div className="text-3xl font-bold" style={{ color: (finding.cvss_score ?? 0) >= 7 ? '#ef4444' : (finding.cvss_score ?? 0) >= 4 ? '#eab308' : '#3b82f6' }}>
              {finding.cvss_score?.toFixed(1) ?? '—'}
            </div>
            <div className="text-[10px] text-slate-600 font-mono mt-1 truncate">{finding.cvss_vector || ''}</div>
          </div>
          <div className="bg-[#0b1322] rounded-xl p-4 text-center">
            <div className="text-[11px] text-slate-500 uppercase">EPSS</div>
            <div className="text-3xl font-bold text-slate-200">{finding.epss_score != null ? `${(finding.epss_score * 100).toFixed(1)}%` : '—'}</div>
            <div className="text-[10px] text-slate-600 mt-1">вероятность эксплуатации</div>
          </div>
          <div className="bg-[#0b1322] rounded-xl p-4 text-center">
            <div className="text-[11px] text-slate-500 uppercase">CISA KEV</div>
            {finding.kev_active ? (
              <div className="text-lg font-bold text-red-400 mt-2">В эксплуатации</div>
            ) : (
              <div className="text-lg font-bold text-slate-500 mt-2">Нет</div>
            )}
          </div>
          <div className="bg-[#0b1322] rounded-xl p-4 text-center">
            <div className="text-[11px] text-slate-500 uppercase">Риск XENO</div>
            <div className="text-3xl font-bold" style={{ color: (finding.risk_score ?? 0) >= 7 ? '#ef4444' : (finding.risk_score ?? 0) >= 4 ? '#eab308' : '#3b82f6' }}>
              {finding.risk_score?.toFixed(1) ?? '—'}
            </div>
          </div>
        </div>

        {/* Description */}
        <div className="mt-6">
          <div className="text-xs text-slate-500 uppercase tracking-wide mb-2">Описание</div>
          <p className="text-sm text-slate-300 leading-relaxed">{finding.description || finding.title}</p>
        </div>

        {/* Evidence */}
        {finding.evidence && (
          <div className="mt-4">
            <div className="text-xs text-slate-500 uppercase tracking-wide mb-2">Доказательства</div>
            <pre className="bg-[#0b1322] border border-[#1e293b] rounded-lg p-3 text-xs text-slate-400 font-mono whitespace-pre-wrap max-h-60 overflow-y-auto">
              {finding.evidence}
            </pre>
          </div>
        )}

        {/* Remediation */}
        <div className="mt-4">
          <div className="text-xs text-slate-500 uppercase tracking-wide mb-2">Ремедиация</div>
          <div className="bg-[#0b1322] border border-[#1e293b] rounded-lg p-3 text-sm text-green-400 font-mono">
            {finding.remediation || 'Рекомендация не сформирована — обновите ПО до актуальной версии.'}
          </div>
        </div>

        <form onSubmit={requestRiskException} className="mt-4 rounded-lg border border-amber-900/50 bg-amber-950/10 p-4">
          <div className="mb-2 text-xs uppercase tracking-wide text-amber-400">Запрос исключения риска</div>
          <p className="mb-3 text-xs text-slate-500">Принятие риска вступит в силу только после решения администратора и автоматически закончится в выбранный срок.</p>
          <div className="grid gap-2 md:grid-cols-[1fr_220px_auto]"><input required minLength={20} maxLength={5000} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" placeholder="Обоснование и компенсирующие меры" value={riskForm.reason} onChange={e=>setRiskForm({...riskForm,reason:e.target.value})}/><input required type="datetime-local" className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm" value={riskForm.expires_at} onChange={e=>setRiskForm({...riskForm,expires_at:e.target.value})}/><button className="rounded-lg border border-amber-700 px-3 text-sm text-amber-300">Отправить</button></div>
          {riskMessage&&<p className="mt-2 text-xs text-amber-300">{riskMessage}</p>}
        </form>

        {/* AI */}
        <div className="mt-4">
          <div className="flex items-center gap-2 mb-2">
            <Brain size={14} className="text-blue-400" />
            <span className="text-xs text-slate-500 uppercase tracking-wide">AI Анализ</span>
            <button
              onClick={requestAI}
              disabled={explaining}
              className="ml-auto text-xs bg-blue-600/20 border border-blue-500/50 text-blue-300 px-3 py-1.5 rounded-lg hover:bg-blue-600/30 disabled:opacity-50"
            >
              {explaining ? 'Анализ...' : explanation || finding.ai_explanation ? 'Обновить' : 'Получить объяснение'}
            </button>
          </div>
          {explaining ? (
            <div className="bg-[#0b1322] border border-blue-900/50 rounded-lg p-4 text-center">
              <div className="w-6 h-6 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mx-auto" />
            </div>
          ) : explainError ? (
            <div className="bg-red-900/20 border border-red-800 rounded-lg p-4 text-red-400 text-sm">{explainError}</div>
          ) : explanation || finding.ai_explanation ? (
            <div className="bg-[#0b1322] border border-blue-900/50 rounded-lg p-4 text-sm text-slate-300 leading-relaxed whitespace-pre-wrap">
              {explanation || finding.ai_explanation}
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
