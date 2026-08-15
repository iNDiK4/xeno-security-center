"use client";

import { useState } from 'react';
import { api } from '@/lib/api';
import { Search, Globe, Shield, Wifi, Terminal, Loader, ExternalLink, AlertTriangle, CheckCircle2, XCircle } from 'lucide-react';

type ToolId = 'ports' | 'cve' | 'ssl' | 'dns' | 'subdomains';

interface ToolResult {
  data: any;
  error?: string;
}

function cvssColor(score: number | null): string {
  if (score === null) return '#64748b';
  if (score >= 9) return '#ef4444';
  if (score >= 7) return '#f97316';
  if (score >= 4) return '#eab308';
  return '#3b82f6';
}

function PortResult({ data }: { data: any }) {
  if (!data) return null;
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3 text-sm">
        <span className={`px-2.5 py-1 rounded-full text-xs font-medium ${data.host_up ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'}`}>
          {data.host_up ? 'Хост онлайн' : 'Хост недоступен'}
        </span>
        <span className="text-slate-400">Открыто портов: <b className="text-slate-200">{data.ports_count}</b></span>
        {data.os_guess && <span className="text-slate-400">ОС: <b className="text-slate-200">{data.os_guess}</b></span>}
      </div>
      {data.ports.length > 0 ? (
        <div className="border border-[#1e293b] rounded-lg overflow-hidden">
          <table className="w-full text-sm">
            <thead className="bg-[#111c2e]">
              <tr>
                <th className="text-left px-4 py-2 text-xs text-slate-500 uppercase">Порт</th>
                <th className="text-left px-4 py-2 text-xs text-slate-500 uppercase">Протокол</th>
                <th className="text-left px-4 py-2 text-xs text-slate-500 uppercase">Статус</th>
                <th className="text-left px-4 py-2 text-xs text-slate-500 uppercase">Сервис</th>
                <th className="text-left px-4 py-2 text-xs text-slate-500 uppercase">Версия</th>
              </tr>
            </thead>
            <tbody>
              {data.ports.map((p: any, i: number) => (
                <tr key={i} className="border-t border-[#1e293b]">
                  <td className="px-4 py-2 font-mono text-blue-400 font-semibold">{p.port}/{p.protocol}</td>
                  <td className="px-4 py-2 text-slate-400">{p.protocol}</td>
                  <td className="px-4 py-2">
                    <span className={`text-xs px-2 py-0.5 rounded-full ${p.state === 'open' ? 'bg-green-500/20 text-green-400' : 'bg-slate-700 text-slate-400'}`}>{p.state}</span>
                  </td>
                  <td className="px-4 py-2 text-slate-200">{p.service}</td>
                  <td className="px-4 py-2 text-slate-500">{p.version || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="text-slate-500 text-sm">Открытых портов не обнаружено</p>
      )}
    </div>
  );
}

function CVEResult({ data }: { data: any }) {
  if (!data) return null;
  if (!data.found) return (
    <div className="flex items-center gap-2 text-yellow-400 text-sm">
      <AlertTriangle size={16} /> {data.message}
    </div>
  );
  const sevColor = cvssColor(data.cvss_score);
  return (
    <div className="mx-auto max-w-[1680px] space-y-5">
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="font-mono text-lg font-bold text-yellow-400">{data.cve_id}</div>
          <p className="text-sm text-slate-300 mt-1 leading-relaxed">{data.title}</p>
        </div>
        <a href={data.nvd_url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 text-xs bg-blue-600/20 border border-blue-500/50 text-blue-300 px-3 py-1.5 rounded-lg hover:bg-blue-600/30 transition-colors whitespace-nowrap">
          Открыть в NVD <ExternalLink size={12} />
        </a>
      </div>

      <div className="grid grid-cols-4 gap-3">
        <div className="bg-[#0b1322] border border-[#1e293b] rounded-xl p-4 text-center">
          <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">CVSS v{data.cvss_version}</div>
          <div className="text-3xl font-bold" style={{ color: sevColor }}>{data.cvss_score}</div>
          <div className="text-xs mt-1 font-medium" style={{ color: sevColor }}>{data.severity}</div>
        </div>
        <div className="bg-[#0b1322] border border-[#1e293b] rounded-xl p-4 text-center">
          <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">EPSS</div>
          <div className="text-3xl font-bold text-slate-200">{data.epss !== null ? `${(data.epss * 100).toFixed(1)}%` : '—'}</div>
          <div className="text-xs text-slate-500 mt-1">вероятность эксплуатации</div>
        </div>
        <div className="bg-[#0b1322] border border-[#1e293b] rounded-xl p-4 text-center">
          <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">Опубликована</div>
          <div className="text-sm font-medium text-slate-200 mt-2">{data.published ? data.published.slice(0, 10) : '—'}</div>
          <div className="text-xs text-slate-500 mt-1">изменена: {data.modified ? data.modified.slice(0, 10) : '—'}</div>
        </div>
        <div className="bg-[#0b1322] border border-[#1e293b] rounded-xl p-4 text-center">
          <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">Ссылок</div>
          <div className="text-3xl font-bold text-slate-200">{data.references?.length || 0}</div>
          <div className="text-xs text-slate-500 mt-1">в NVD</div>
        </div>
      </div>

      <div className="bg-[#0b1322] border border-[#1e293b] rounded-lg p-3">
        <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">CVSS Vector</div>
        <div className="font-mono text-xs text-slate-400 break-all">{data.cvss_vector || '—'}</div>
      </div>

      {data.weaknesses && data.weaknesses.length > 0 && (
        <div>
          <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">CWE</div>
          <div className="flex flex-wrap gap-2">
            {data.weaknesses.map((w: string, i: number) => (
              <span key={i} className="text-xs bg-[#0b1322] border border-[#1e293b] px-2.5 py-1 rounded-lg text-slate-300">{w}</span>
            ))}
          </div>
        </div>
      )}

      {data.references && data.references.length > 0 && (
        <div>
          <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">Ссылки</div>
          <div className="flex flex-col gap-1">
            {data.references.map((r: string, i: number) => (
              <a key={i} href={r} target="_blank" rel="noopener noreferrer" className="text-xs text-blue-400 hover:underline truncate">
                {r}
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function SSLResult({ data }: { data: any }) {
  if (!data) return null;
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3">
        {data.expired ? (
          <span className="flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-red-500/20 text-red-400"><XCircle size={13} /> Истёк</span>
        ) : data.expires_soon ? (
          <span className="flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-yellow-500/20 text-yellow-400"><AlertTriangle size={13} /> Истекает через {data.days_left} дн.</span>
        ) : (
          <span className="flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-green-500/20 text-green-400"><CheckCircle2 size={13} /> Действителен</span>
        )}
        <span className="text-sm text-slate-300">{data.protocol}</span>
        <span className="text-sm text-slate-500 font-mono">{data.cipher}</span>
      </div>
      <div className="grid grid-cols-2 gap-3 text-sm">
        <div className="bg-[#0b1322] border border-[#1e293b] rounded-lg p-3">
          <div className="text-[10px] text-slate-500 uppercase mb-1">Владелец</div>
          <div className="text-slate-200">{data.subject?.commonName || '—'}</div>
          <div className="text-xs text-slate-500">{data.subject?.organizationName || ''}</div>
        </div>
        <div className="bg-[#0b1322] border border-[#1e293b] rounded-lg p-3">
          <div className="text-[10px] text-slate-500 uppercase mb-1">Эмитент</div>
          <div className="text-slate-200">{data.issuer?.commonName || '—'}</div>
          <div className="text-xs text-slate-500">{data.issuer?.organizationName || ''}</div>
        </div>
      </div>
      <div className="flex gap-6 text-sm">
        <div>
          <div className="text-[10px] text-slate-500 uppercase">Действует с</div>
          <div className="text-slate-300 font-mono text-xs">{data.not_before}</div>
        </div>
        <div>
          <div className="text-[10px] text-slate-500 uppercase">Действует до</div>
          <div className="text-slate-300 font-mono text-xs">{data.not_after}</div>
        </div>
        <div>
          <div className="text-[10px] text-slate-500 uppercase">Осталось дней</div>
          <div className={`font-bold ${data.days_left > 30 ? 'text-green-400' : data.days_left > 0 ? 'text-yellow-400' : 'text-red-400'}`}>{data.days_left}</div>
        </div>
      </div>
      {data.san && data.san.length > 0 && (
        <div>
          <div className="text-[10px] text-slate-500 uppercase mb-1">SAN (домены в сертификате)</div>
          <div className="flex flex-wrap gap-1.5">
            {data.san.map((s: any, i: number) => (
              <span key={i} className="text-xs font-mono bg-[#0b1322] border border-[#1e293b] px-2 py-0.5 rounded text-slate-400">{s[1]}</span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function DNSResult({ data }: { data: any }) {
  if (!data) return null;
  const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME'];
  return (
    <div className="space-y-3">
      <div className="text-sm text-slate-400">Записи для <b className="text-slate-200 font-mono">{data.domain}</b></div>
      {types.map(t => (
        <div key={t}>
          <div className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">{t} — {data.records?.[t]?.length || 0}</div>
          <div className="flex flex-wrap gap-1.5">
            {(data.records?.[t] || []).map((r: string, i: number) => (
              <span key={i} className="text-xs font-mono bg-[#0b1322] border border-[#1e293b] px-2.5 py-1 rounded text-slate-300">{r}</span>
            ))}
            {(data.records?.[t] || []).length === 0 && <span className="text-xs text-slate-600">—</span>}
          </div>
        </div>
      ))}
    </div>
  );
}

function SubdomainResult({ data }: { data: any }) {
  if (!data) return null;
  return (
    <div className="space-y-3">
      <div className="text-sm text-slate-400">
        Найдено поддоменов: <b className="text-slate-200">{data.count}</b> (Certificate Transparency, crt.sh)
      </div>
      <div className="flex flex-wrap gap-1.5 max-h-64 overflow-y-auto">
        {data.subdomains?.map((s: string, i: number) => (
          <span key={i} className="text-xs font-mono bg-[#0b1322] border border-[#1e293b] px-2.5 py-1 rounded text-slate-300">{s}</span>
        ))}
      </div>
    </div>
  );
}

export default function ToolsPage() {
  const [activeTab, setActiveTab] = useState<ToolId>('ports');
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const [results, setResults] = useState<Record<string, ToolResult>>({});
  const [loading, setLoading] = useState<Record<string, boolean>>({});

  const runTool = async (tool: ToolId) => {
    const input = inputs[tool] || '';
    if (!input.trim()) return;
    setLoading(prev => ({ ...prev, [tool]: true }));
    try {
      let data: any;
      switch (tool) {
        case 'ports': data = await api.quickPortScan(input.trim()); break;
        case 'cve': data = await api.lookupCVE(input.trim()); break;
        case 'ssl': data = await api.checkSSL(input.trim()); break;
        case 'dns': data = await api.dnsLookup(input.trim()); break;
        case 'subdomains': data = await api.findSubdomains(input.trim()); break;
      }
      setResults(prev => ({ ...prev, [tool]: { data } }));
    } catch (e: any) {
      setResults(prev => ({ ...prev, [tool]: { data: null, error: e.message || 'Ошибка' } }));
    } finally {
      setLoading(prev => ({ ...prev, [tool]: false }));
    }
  };

  const tabs: { id: ToolId; label: string; icon: any; placeholder: string; example: string }[] = [
    { id: 'ports', label: 'Сканер портов', icon: Terminal, placeholder: 'IP-адрес (напр. 192.168.3.86)', example: 'nmap -sV по 100 популярным портам' },
    { id: 'cve', label: 'Поиск CVE', icon: Shield, placeholder: 'CVE-ID (напр. CVE-2024-6387)', example: 'данные из NVD API + EPSS' },
    { id: 'ssl', label: 'Проверка SSL', icon: Globe, placeholder: 'Домен (напр. example.com)', example: 'реальный TLS-handshake' },
    { id: 'dns', label: 'DNS-запрос', icon: Wifi, placeholder: 'Домен (напр. example.com)', example: 'A, AAAA, MX, NS, TXT, CNAME' },
    { id: 'subdomains', label: 'Поддомены', icon: Search, placeholder: 'Домен (напр. example.com)', example: 'Certificate Transparency (crt.sh)' },
  ];

  const active = tabs.find(t => t.id === activeTab)!;
  const result = results[activeTab];

  const renderResult = () => {
    if (!result) return null;
    if (result.error) return (
      <div className="flex items-center gap-2 bg-red-900/30 border border-red-800 rounded-lg p-4 text-red-400 text-sm">
        <AlertTriangle size={16} /> {result.error}
      </div>
    );
    switch (activeTab) {
      case 'ports': return <PortResult data={result.data} />;
      case 'cve': return <CVEResult data={result.data} />;
      case 'ssl': return <SSLResult data={result.data} />;
      case 'dns': return <DNSResult data={result.data} />;
      case 'subdomains': return <SubdomainResult data={result.data} />;
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div><div className="eyebrow">Operator toolbox</div><h1>Инструменты безопасности</h1></div>
        <span className="text-xs text-slate-500">Реальные проверки через backend: Nmap, NVD API, TLS, DNS, crt.sh</span>
      </div>

      {/* Tool Tabs */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-5">
        {tabs.map(tab => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={`flex flex-col items-center gap-2 p-4 rounded-xl border transition-all ${
              activeTab === tab.id
                ? 'bg-[#111c2e] border-blue-500 text-blue-400'
                : 'bg-[#0f172a]/50 border-[#1f2937] text-slate-400 hover:border-slate-600 hover:text-slate-200'
            }`}
          >
            <tab.icon size={22} />
            <span className="text-sm font-medium">{tab.label}</span>
          </button>
        ))}
      </div>

      {/* Active Tool */}
      <div className="panel p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="font-semibold">{active.label}</h2>
            <span className="text-xs text-slate-500">{active.example}</span>
          </div>
        </div>

        <div className="flex gap-3 mb-5">
          <input
            type="text"
            placeholder={active.placeholder}
            value={inputs[activeTab] || ''}
            onChange={e => setInputs(prev => ({ ...prev, [activeTab]: e.target.value }))}
            onKeyDown={e => e.key === 'Enter' && runTool(activeTab)}
            className="flex-1 bg-[#0b1322] border border-[#1e293b] rounded-lg px-4 py-2.5 text-sm focus:outline-none focus:border-blue-500 transition-colors"
          />
          <button
            onClick={() => runTool(activeTab)}
            disabled={loading[activeTab]}
            className="bg-blue-600 hover:bg-blue-700 disabled:bg-blue-800 disabled:cursor-wait text-white px-6 py-2.5 rounded-lg transition-colors font-medium text-sm flex items-center gap-2"
          >
            {loading[activeTab] ? <><Loader size={14} className="animate-spin" /> Выполняется...</> : 'Запустить'}
          </button>
        </div>

        {result && <div className="mt-2">{renderResult()}</div>}
        {!result && !loading[activeTab] && (
          <div className="text-center py-8 text-slate-600 text-sm border border-dashed border-[#1e293b] rounded-lg">
            Введите значение и нажмите «Запустить»
          </div>
        )}
      </div>
    </div>
  );
}
