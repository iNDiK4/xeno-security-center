"use client";

import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { useState } from 'react';
import Link from 'next/link';
import ScanModal from '@/components/ScanModal';

const STATUS_LABELS: Record<string, string> = {
  pending: 'Ожидает',
  running: 'Выполняется',
  completed: 'Готов',
  failed: 'Ошибка',
  cancelled: 'Отменён',
};

const STATUS_COLORS: Record<string, string> = {
  pending: 'border-slate-500/20 bg-slate-500/10 text-slate-400',
  running: 'border-sky-500/20 bg-sky-500/10 text-sky-400',
  completed: 'border-emerald-500/20 bg-emerald-500/10 text-emerald-400',
  failed: 'border-rose-500/20 bg-rose-500/10 text-rose-400',
  cancelled: 'border-slate-500/20 bg-slate-500/10 text-slate-500',
};

const SCAN_TYPE_LABELS: Record<string, string> = {
  discovery: 'Обнаружение',
  fingerprint: 'Фингерпринт',
  full: 'Полный скан',
  network_scan: 'Скан сети',
  web_scan: 'Веб-скан',
  host_scan: 'Скан хоста',
};

export default function ScansPage() {
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState('');
  const [showScanModal, setShowScanModal] = useState(false);

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['scans', page, statusFilter],
    queryFn: () => api.scans.list({ page, limit: 20, status: statusFilter || undefined }),
    refetchInterval: 10000,
  });

  const filtered = data?.items || [];

  return (
    <div className="mx-auto max-w-[1680px] space-y-5">
      <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between"><div><div className="eyebrow">Scan operations</div>
        <h1>Сканирования</h1><p>Очередь заданий, состояние движков и результаты проверок.</p></div>
        <div className="flex items-center gap-3">
          <button onClick={() => refetch()} className="btn-secondary">
            ⟳ Обновить
          </button>
          <button
            onClick={() => setShowScanModal(true)}
            className="btn-primary"
          >
            + Новый скан
          </button>
        </div></header>

      {/* Filters */}
      <div className="flex items-center gap-3 border-y border-white/[.06] py-3">
        <select
          value={statusFilter}
          onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }}
          className="input min-w-48"
        >
          <option value="">Все статусы</option>
          <option value="pending">Ожидает</option>
          <option value="running">Выполняется</option>
          <option value="completed">Готов</option>
          <option value="failed">Ошибка</option>
          <option value="cancelled">Отменён</option>
        </select>
      </div>

      {/* Table */}
      <div className="panel overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="border-b border-[#1f2937]">
              <th>Цель</th><th>Тип</th><th>Статус</th><th>Находок</th><th>Дата</th>
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr><td colSpan={5} className="px-6 py-12 text-center text-slate-500">Загрузка...</td></tr>
            ) : filtered.length === 0 ? (
              <tr><td colSpan={5} className="px-6 py-12 text-center text-slate-500">Сканов пока нет — запустите первый скан</td></tr>
            ) : (
              filtered.map((scan: any) => (
                <tr key={scan.id} className="border-b border-[#1f2937] hover:bg-[#111827] transition-colors">
                  <td>
                    <Link href={`/scans/${scan.id}`} className="font-medium hover:text-blue-400 transition-colors font-mono">
                      {scan.target}
                    </Link>
                  </td>
                  <td>{SCAN_TYPE_LABELS[scan.scan_type] || scan.scan_type}</td>
                  <td>
                    <span className={`status ${STATUS_COLORS[scan.status] || ''}`}>
                      {STATUS_LABELS[scan.status] || scan.status}
                    </span>
                  </td>
                  <td className="font-mono">{scan.findings_count}</td>
                  <td className="text-slate-500">
                    {new Date(scan.created_at).toLocaleString('ru-RU')}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {data && data.total > data.page_size && (
        <div className="flex items-center justify-between">
          <span className="text-sm text-slate-400">Всего: {data.total}</span>
          <div className="flex gap-2">
            <button
              disabled={page <= 1}
              onClick={() => setPage(p => p - 1)}
              className="btn-secondary disabled:opacity-40"
            >
              ← Назад
            </button>
            <span className="px-3 py-1 text-sm text-slate-400">Стр. {page}</span>
            <button
              disabled={page * data.page_size >= data.total}
              onClick={() => setPage(p => p + 1)}
              className="btn-secondary disabled:opacity-40"
            >
              Вперёд →
            </button>
          </div>
        </div>
      )}

      {showScanModal && <ScanModal onClose={() => setShowScanModal(false)} />}
    </div>
  );
}
