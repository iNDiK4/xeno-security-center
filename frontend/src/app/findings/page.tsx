"use client";

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import Link from 'next/link';

interface Finding {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  cve_ids: string[] | null;
  cvss_score: number | null;
  cvss_vector?: string | null;
  epss_score: number | null;
  kev_active: boolean;
  risk_score: number | null;
  scanner_engine: string;
  asset_id?: string | null;
  ai_explanation: string | null;
  remediation: string | null;
  created_at?: string;
}

interface AssetRef {
  id: string;
  hostname?: string;
  ip_address?: string;
}

const SEV_STYLES: Record<string, { bg: string; text: string; label: string }> = {
  critical: { bg: '#ef444420', text: '#ef4444', label: 'Критично' },
  high: { bg: '#f9731620', text: '#f97316', label: 'Высокое' },
  medium: { bg: '#eab30820', text: '#eab308', label: 'Среднее' },
  low: { bg: '#3b82f620', text: '#3b82f6', label: 'Низкое' },
  info: { bg: '#64748b20', text: '#94a3b8', label: 'Инфо' },
};

function cvssColor(score: number | null): string {
  if (score === null) return '#64748b';
  if (score >= 9) return '#ef4444';
  if (score >= 7) return '#f97316';
  if (score >= 4) return '#eab308';
  return '#3b82f6';
}

export default function FindingsPage() {
  const [severityFilter, setSeverityFilter] = useState('');
  const [selected, setSelected] = useState<Finding | null>(null);
  const [showAI, setShowAI] = useState(false);
  const [explaining, setExplaining] = useState(false);
  const [explanation, setExplanation] = useState<string | null>(null);
  const [explainError, setExplainError] = useState('');

  // Real data from backend
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['findings', severityFilter],
    queryFn: () => api.findings.list({ severity: severityFilter || undefined, page: 1, limit: 100 }),
  });

  // Assets for hostname/IP resolution
  const { data: assetsData } = useQuery({
    queryKey: ['assets', 'all'],
    queryFn: () => api.assets.list({ page: 1, limit: 200 }),
  });

  const assetsMap = new Map<string, AssetRef>();
  (assetsData?.items || []).forEach((a: any) => assetsMap.set(a.id, a));

  const findings: Finding[] = (data?.items || []).map((f: any) => ({
    id: f.id,
    severity: f.severity,
    title: f.title,
    cve_ids: f.cve_ids || [],
    cvss_score: f.cvss_score,
    cvss_vector: f.cvss_vector,
    epss_score: f.epss_score,
    kev_active: f.kev_active,
    risk_score: f.risk_score,
    scanner_engine: f.scanner_engine,
    asset_id: f.asset_id,
    ai_explanation: f.ai_explanation,
    remediation: f.remediation,
    created_at: f.created_at,
  }));

  const resolveAsset = (f: Finding) => {
    if (!f.asset_id) return null;
    return assetsMap.get(f.asset_id) || null;
  };

  const requestAI = async (f: Finding) => {
    setExplaining(true);
    setExplainError('');
    setExplanation(null);
    try {
      const res = await api.findings.explain(f.id);
      setExplanation(res.explanation);
    } catch (e: any) {
      setExplainError(e.message || 'AI недоступен — добавьте AI_API_KEY в .env на сервере');
    } finally {
      setExplaining(false);
    }
  };

  return (
    <div className="mx-auto max-w-[1680px] space-y-5">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between"><div><div className="eyebrow">Vulnerability management</div><h1>Уязвимости</h1><p>Нормализованные находки, эксплуатационная вероятность и приоритет устранения.</p></div><div className="text-right"><div className="font-mono text-2xl font-semibold">{data?.total ?? 0}</div><div className="text-[10px] uppercase tracking-wider text-slate-600">находок</div></div></header>

      {/* Severity filter pills */}
      <div className="flex flex-wrap gap-1.5 border-y border-white/[.06] py-3">
        {[
          { value: '', label: 'Все' },
          { value: 'critical', label: 'Критичные' },
          { value: 'high', label: 'Высокие' },
          { value: 'medium', label: 'Средние' },
          { value: 'low', label: 'Низкие' },
        ].map(f => (
          <button
            key={f.value}
            onClick={() => setSeverityFilter(f.value)}
            className={`min-h-8 rounded-md border px-3 py-1.5 text-[11px] font-medium transition-colors ${
              severityFilter === f.value
                ? 'border-sky-500/30 bg-sky-500/10 text-sky-400'
                : 'border-white/[.08] bg-white/[.02] text-slate-500 hover:border-white/[.15] hover:text-slate-200'
            }`}
          >
            {f.label}
          </button>
        ))}
        <button
          onClick={() => refetch()}
          className="btn-secondary ml-auto"
        >
          ⟳ Обновить
        </button>
      </div>

      {/* Loading */}
      {isLoading && (
        <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-12 text-center">
          <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mx-auto mb-4" />
          <p className="text-slate-500 text-sm">Загрузка находок из БД...</p>
        </div>
      )}

      {/* Error */}
      {isError && (
        <div className="bg-red-900/20 border border-red-800 rounded-xl p-8 text-center">
          <p className="text-red-400 text-sm mb-3">Не удалось загрузить данные: {(error as any)?.message || 'ошибка API'}</p>
          <button onClick={() => refetch()} className="px-4 py-2 bg-red-600/30 hover:bg-red-600/50 text-red-300 rounded-lg text-sm">
            Повторить
          </button>
        </div>
      )}

      {/* Empty state */}
      {!isLoading && !isError && findings.length === 0 && (
        <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-12 text-center">
          <div className="text-4xl mb-4">🔍</div>
          <h3 className="text-slate-200 font-semibold mb-2">Находок пока нет</h3>
          <p className="text-slate-500 text-sm mb-6 max-w-md mx-auto">
            Запустите первое сканирование — результаты Nmap, Nuclei и Trivy появятся здесь с CVE, CVSS, EPSS и риск-скорингом.
          </p>
          <Link href="/scans" className="inline-flex items-center gap-2 bg-blue-600 hover:bg-blue-700 text-white px-5 py-2.5 rounded-lg text-sm font-medium transition-colors">
            Перейти к сканированию →
          </Link>
        </div>
      )}

      {/* Table */}
      {!isLoading && !isError && findings.length > 0 && (
        <div className="panel overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-[#1f2937]">
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Критичность</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Уязвимость</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">CVE</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">CVSS</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">EPSS</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">KEV</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Актив</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Риск</th>
                <th className="text-left px-4 py-3 text-xs font-medium text-slate-500 uppercase tracking-wide">Сканер</th>
              </tr>
            </thead>
            <tbody>
              {findings.map(f => {
                const sev = SEV_STYLES[f.severity] || SEV_STYLES.info;
                const asset = resolveAsset(f);
                return (
                  <tr
                    key={f.id}
                    onClick={() => { setSelected(f); setShowAI(false); setExplanation(f.ai_explanation); }}
                    className="cursor-pointer"
                  >
                    <td className="px-4 py-3">
                      <span className="status" style={{ background: sev.bg, color: sev.text, borderColor: `${sev.text}33` }}>
                        {sev.label}
                      </span>
                    </td>
                    <td className="px-4 py-3 max-w-sm truncate text-slate-200">{f.title}</td>
                    <td className="px-4 py-3">
                      {f.cve_ids && f.cve_ids.length > 0 ? (
                        <a
                          href={`https://nvd.nist.gov/vuln/detail/${f.cve_ids[0]}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          onClick={e => e.stopPropagation()}
                          className="font-mono text-xs text-yellow-400 hover:text-yellow-300 hover:underline"
                        >
                          {f.cve_ids[0]}
                        </a>
                      ) : (
                        <span className="text-slate-600">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono font-bold" style={{ color: cvssColor(f.cvss_score) }}>
                      {f.cvss_score !== null && f.cvss_score !== undefined ? f.cvss_score.toFixed(1) : '—'}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-400">
                      {f.epss_score !== null && f.epss_score !== undefined ? `${(f.epss_score * 100).toFixed(1)}%` : '—'}
                    </td>
                    <td className="px-4 py-3">
                      {f.kev_active ? (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-medium bg-red-500/20 text-red-400">В эксплуатации</span>
                      ) : (
                        <span className="text-slate-600 text-xs">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <div className="text-xs text-slate-300">{asset?.hostname || '—'}</div>
                      <div className="text-[10px] text-slate-600 font-mono">{asset?.ip_address || ''}</div>
                    </td>
                    <td className="px-4 py-3 font-mono font-bold" style={{ color: cvssColor(f.risk_score) }}>
                      {f.risk_score !== null && f.risk_score !== undefined ? f.risk_score.toFixed(1) : '—'}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">{f.scanner_engine}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Detail Overlay */}
      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-6" onClick={() => setSelected(null)}>
          <div className="w-full max-w-3xl max-h-[85vh] overflow-y-auto rounded-lg border border-white/[.12] bg-[#0a0e15] shadow-2xl" onClick={e => e.stopPropagation()}>
            {/* Header */}
            <div className="p-6 border-b border-slate-800">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <div className="flex items-center gap-3 mb-2">
                    {(() => { const s = SEV_STYLES[selected.severity] || SEV_STYLES.info; return (
                      <span className="px-2.5 py-1 rounded-full text-xs font-medium" style={{ background: s.bg, color: s.text }}>{s.label}</span>
                    ); })()}
                    {(selected.cve_ids || []).map(cve => (
                      <a key={cve} href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noopener noreferrer" className="font-mono text-sm text-yellow-400 hover:underline">
                        {cve} ↗
                      </a>
                    ))}
                  </div>
                  <h2 className="text-lg font-bold text-slate-100">{selected.title}</h2>
                  <div className="text-xs text-slate-500 mt-1">
                    {(() => { const a = resolveAsset(selected); return a ? `${a.hostname || ''} · ${a.ip_address || ''}` : ''; })()}
                    {selected.created_at ? ` · обнаружено ${new Date(selected.created_at).toLocaleString('ru-RU')}` : ''}
                    {selected.scanner_engine ? ` · ${selected.scanner_engine}` : ''}
                  </div>
                </div>
                <button onClick={() => setSelected(null)} className="text-slate-500 hover:text-slate-300 text-xl">✕</button>
              </div>
            </div>

            {/* Metrics */}
            <div className="grid grid-cols-4 gap-3 p-6 border-b border-slate-800">
              <div className="bg-[#0b1322] rounded-xl p-4 text-center">
                <div className="text-[11px] text-slate-500 uppercase tracking-wide mb-1">CVSS</div>
                <div className="text-3xl font-bold" style={{ color: cvssColor(selected.cvss_score) }}>{selected.cvss_score?.toFixed(1) ?? '—'}</div>
                <div className="text-[10px] text-slate-600 font-mono mt-1 truncate" title={selected.cvss_vector || ''}>{selected.cvss_vector || ''}</div>
              </div>
              <div className="bg-[#0b1322] rounded-xl p-4 text-center">
                <div className="text-[11px] text-slate-500 uppercase tracking-wide mb-1">EPSS</div>
                <div className="text-3xl font-bold text-slate-200">{selected.epss_score != null ? `${(selected.epss_score * 100).toFixed(1)}%` : '—'}</div>
                <div className="text-[10px] text-slate-600 mt-1">вероятность эксплуатации</div>
              </div>
              <div className="bg-[#0b1322] rounded-xl p-4 text-center">
                <div className="text-[11px] text-slate-500 uppercase tracking-wide mb-1">CISA KEV</div>
                {selected.kev_active ? (
                  <div className="text-lg font-bold text-red-400 mt-2">В эксплуатации</div>
                ) : (
                  <div className="text-lg font-bold text-slate-500 mt-2">Нет</div>
                )}
                <div className="text-[10px] text-slate-600 mt-1">каталог CISA</div>
              </div>
              <div className="bg-[#0b1322] rounded-xl p-4 text-center">
                <div className="text-[11px] text-slate-500 uppercase tracking-wide mb-1">Риск XENO</div>
                <div className="text-3xl font-bold" style={{ color: cvssColor(selected.risk_score) }}>{selected.risk_score?.toFixed(1) ?? '—'}</div>
                <div className="text-[10px] text-slate-600 mt-1">скорректированный</div>
              </div>
            </div>

            {/* Tabs */}
            <div className="p-6">
              <div className="flex gap-4 border-b border-slate-800 mb-4">
                {['Описание', 'Ремедиация', 'AI Анализ'].map(tab => (
                  <button
                    key={tab}
                    onClick={() => {
                      setShowAI(tab === 'AI Анализ');
                      if (tab === 'AI Анализ' && !explanation && !explaining) requestAI(selected);
                    }}
                    className={`pb-2 text-sm border-b-2 transition-colors ${
                      (tab === 'AI Анализ') === showAI
                        ? 'border-blue-500 text-blue-400'
                        : 'border-transparent text-slate-500 hover:text-slate-300'
                    }`}
                  >
                    {tab}
                  </button>
                ))}
              </div>

              {!showAI ? (
                <div className="space-y-4">
                  <div>
                    <div className="text-xs text-slate-500 uppercase tracking-wide mb-2">Описание</div>
                    <p className="text-sm text-slate-300 leading-relaxed">{selected.title}</p>
                  </div>
                  <div>
                    <div className="text-xs text-slate-500 uppercase tracking-wide mb-2">Рекомендация</div>
                    <div className="bg-[#0b1322] border border-[#1e293b] rounded-lg p-3 text-sm text-green-400 font-mono">
                      {selected.remediation || 'Рекомендация не сформирована — обновите ПО до актуальной версии или проверьте конфигурацию.'}
                    </div>
                  </div>
                  {(selected.cve_ids || []).length > 0 && (
                    <div>
                      <div className="text-xs text-slate-500 uppercase tracking-wide mb-2">Ссылки</div>
                      <div className="flex flex-wrap gap-2">
                        {(selected.cve_ids || []).map(cve => (
                          <a key={cve} href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noopener noreferrer" className="text-xs bg-[#0b1322] border border-[#1e293b] px-3 py-1.5 rounded-lg text-blue-400 hover:border-blue-500">
                            NVD: {cve}
                          </a>
                        ))}
                        <a href={`https://cveawg.mitre.org/api/cve/${(selected.cve_ids || ['CVE-2024-0000'])[0]}`} target="_blank" rel="noopener noreferrer" className="text-xs bg-[#0b1322] border border-[#1e293b] px-3 py-1.5 rounded-lg text-blue-400 hover:border-blue-500">
                          MITRE CVE
                        </a>
                        <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer" className="text-xs bg-[#0b1322] border border-[#1e293b] px-3 py-1.5 rounded-lg text-blue-400 hover:border-blue-500">
                          CISA KEV
                        </a>
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="bg-gradient-to-br from-[#0b1322] to-[#101c33] border border-blue-900/50 rounded-xl p-5">
                  {explaining ? (
                    <div className="text-center py-6">
                      <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin mx-auto mb-3" />
                      <p className="text-sm text-slate-400">AI анализирует уязвимость...</p>
                    </div>
                  ) : explainError ? (
                    <div className="text-center py-6">
                      <p className="text-red-400 text-sm mb-2">{explainError}</p>
                      <p className="text-xs text-slate-500">AI-объяснения работают после добавления AI_API_KEY в .env</p>
                    </div>
                  ) : explanation ? (
                    <div className="text-sm text-slate-300 leading-relaxed whitespace-pre-wrap">{explanation}</div>
                  ) : (
                    <div className="text-center py-6">
                      <p className="text-slate-400 text-sm">Нажмите «AI Анализ», чтобы получить объяснение</p>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
