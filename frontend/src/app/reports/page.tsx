"use client";

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { FileText, Download, Loader } from 'lucide-react';

const REPORT_TYPES = [
  { id: 'executive', label: 'Executive Summary', desc: 'Сводка для руководства: общий риск, топ-уязвимости, рекомендации' },
  { id: 'technical', label: 'Technical Details', desc: 'Полные технические детали всех находок с CVE, CVSS, EPSS' },
  { id: 'compliance', label: 'Compliance', desc: 'Соответствие требованиям (PCI DSS, ISO 27001, NIST)' },
  { id: 'inventory', label: 'Asset Inventory', desc: 'Полный перечень активов с характеристиками' },
];

export default function ReportsPage() {
  const [generating, setGenerating] = useState<string | null>(null);
  const [generated, setGenerated] = useState<string[]>([]);
  const [reportContent, setReportContent] = useState<{ id: string; text: string } | null>(null);

  const { data: assetsData } = useQuery({
    queryKey: ['reports', 'assets'],
    queryFn: () => api.assets.list({ page: 1, limit: 200 }),
  });
  const { data: findingsData } = useQuery({
    queryKey: ['reports', 'findings'],
    queryFn: () => api.findings.list({ page: 1, limit: 200 }),
  });
  const { data: scansData } = useQuery({
    queryKey: ['reports', 'scans'],
    queryFn: () => api.scans.list({ page: 1, limit: 20 }),
  });

  const assets = (assetsData?.items || []) as any[];
  const findings = (findingsData?.items || []) as any[];
  const scans = (scansData?.items || []) as any[];

  const generateReport = async (typeId: string) => {
    const type = REPORT_TYPES.find(t => t.id === typeId)!;
    setGenerating(typeId);
    await new Promise(r => setTimeout(r, 800));

    const now = new Date().toLocaleString('ru-RU');
    let text = `XENO Security — отчёт «${type.label}»\nСформирован: ${now}\n\n`;

    text += `ИСТОЧНИКИ ДАННЫХ\n`;
    text += `Активов: ${assets.length}\n`;
    text += `Находок: ${findings.length}\n`;
    text += `Сканов: ${scans.length}\n\n`;

    if (typeId === 'executive') {
      const crit = findings.filter(f => f.severity === 'critical').length;
      const high = findings.filter(f => f.severity === 'high').length;
      text += `СВОДКА ДЛЯ РУКОВОДСТВА\n`;
      text += `Общий уровень риска: ${crit > 0 ? 'КРИТИЧЕСКИЙ' : high > 0 ? 'ВЫСОКИЙ' : findings.length > 0 ? 'СРЕДНИЙ' : 'НИЗКИЙ'}\n`;
      text += `Критичных уязвимостей: ${crit}\nВысоких: ${high}\n`;
      text += `\nРекомендации:\n- Обновить ПО на всех активах с критичными находками\n`;
      text += `- Приоритизировать устранение по CISA KEV и EPSS\n`;
      text += `- Провести повторное сканирование после ремедиации\n`;
    } else if (typeId === 'technical') {
      text += `ТЕХНИЧЕСКИЕ ДЕТАЛИ\n`;
      findings.slice(0, 50).forEach(f => {
        text += `\n[${f.severity?.toUpperCase()}] ${f.title}\n`;
        if (f.cve_ids?.length) text += `  CVE: ${f.cve_ids.join(', ')}\n`;
        text += `  CVSS: ${f.cvss_score ?? '—'} | EPSS: ${f.epss_score != null ? (f.epss_score * 100).toFixed(1) + '%' : '—'} | Риск: ${f.risk_score?.toFixed(1) ?? '—'}\n`;
        text += `  Сканер: ${f.scanner_engine}\n`;
        if (f.remediation) text += `  Ремедиация: ${f.remediation}\n`;
      });
    } else if (typeId === 'compliance') {
      text += `СООТВЕТСТВИЕ ТРЕБОВАНИЯМ\n`;
      text += `- PCI DSS 4.0: требуется постоянный мониторинг и сканирование (ASV)\n`;
      text += `- ISO 27001 A.12.6.1: управление техническими уязвимостями\n`;
      text += `- NIST 800-53 RA-5: сканирование уязвимостей\n\n`;
      text += `Статус: ${findings.length === 0 ? 'соответствует' : 'требует внимания — найдены уязвимости'}\n`;
    } else if (typeId === 'inventory') {
      text += `ИНВЕНТАРИЗАЦИЯ АКТИВОВ\n`;
      assets.forEach(a => {
        const fs = findings.filter(f => f.asset_id === a.id);
        text += `\n${a.ip_address}  ${a.hostname || '—'}  ОС: ${a.os_guess || '—'}  Находок: ${fs.length}\n`;
      });
    }

    setGenerated(prev => [type.label, ...prev].slice(0, 10));
    setReportContent({ id: typeId, text });
    setGenerating(null);
  };

  const download = () => {
    if (!reportContent) return;
    const blob = new Blob([reportContent.text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `xeno-report-${reportContent.id}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <h1 className="text-xl font-bold">Отчёты</h1>

      {/* Report types */}
      <div className="grid grid-cols-2 gap-3">
        {REPORT_TYPES.map(type => (
          <div key={type.id} className="bg-[#0f172a] border border-[#1f2937] rounded-xl p-5 flex flex-col">
            <div className="flex items-center gap-2 mb-2">
              <FileText size={16} className="text-blue-400" />
              <h3 className="font-semibold">{type.label}</h3>
            </div>
            <p className="text-xs text-slate-500 flex-1">{type.desc}</p>
            <button
              onClick={() => generateReport(type.id)}
              disabled={generating !== null}
              className="mt-4 flex items-center justify-center gap-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white px-4 py-2 rounded-lg text-sm transition-colors"
            >
              {generating === type.id ? <><Loader size={14} className="animate-spin" /> Формирование...</> : 'Сформировать'}
            </button>
          </div>
        ))}
      </div>

      {/* Generated report */}
      {reportContent && (
        <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-[#1f2937] flex items-center justify-between">
            <h2 className="font-semibold">Сформированный отчёт</h2>
            <button onClick={download} className="flex items-center gap-2 bg-[#0b1322] border border-[#1e293b] hover:border-slate-600 text-slate-300 px-4 py-2 rounded-lg text-sm transition-colors">
              <Download size={14} /> Скачать .txt
            </button>
          </div>
          <pre className="p-6 text-xs text-slate-300 font-mono whitespace-pre-wrap max-h-96 overflow-y-auto">
            {reportContent.text}
          </pre>
        </div>
      )}

      {/* History */}
      {generated.length > 0 && (
        <div className="bg-[#0f172a] border border-[#1f2937] rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-[#1f2937]">
            <h2 className="font-semibold">История отчётов</h2>
          </div>
          <div className="divide-y divide-[#1f2937]">
            {generated.map((g, i) => (
              <div key={i} className="px-6 py-3 text-sm text-slate-300 flex items-center justify-between">
                <span>{g}</span>
                <span className="text-xs text-slate-500">{new Date().toLocaleString('ru-RU')}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
