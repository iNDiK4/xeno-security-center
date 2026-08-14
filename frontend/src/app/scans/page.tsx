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
  pending: 'bg-slate-500',
  running: 'bg-blue-500 animate-pulse',
  completed: 'bg-green-500',
  failed: 'bg-red-500',
  cancelled: 'bg-slate-600',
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
    queryFn: () => api.scans.list({ page, limit: 20 }),
    refetchInterval: 10000,
  });

  const filtered = statusFilter
    ? (data?.items || []).filter((s: any) => s.status === statusFilter)
    : (data?.items || []);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Сканирование</h1>
        <div className="flex items-center gap-3">
          <button onClick={() => refetch()} className="bg-[#0d1220] border border-[#1f2937] hover:border-slate-600 text-slate-300 px-4 py-2 rounded-lg transition-colors text-sm">
            ⟳ Обновить
          </button>
          <button
            onClick={() => setShowScanModal(true)}
            className="bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded-lg transition-colors"
          >
            + Новый скан
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="flex gap-3">
        <select
          value={statusFilter}
          onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }}
          className="bg-[#0d1220] border border-[#1f2937] rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-blue-500"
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
      <div className="bg-[#0d1220] border border-[#1f2937] rounded-xl overflow-hidden">
        <table className="w-full">
          <thead>
            <tr className="border-b border-[#1f2937]">
              <th className="text-left px-6 py-3 text-sm font-medium text-slate-400">Цель</th>
              <th className="text-left px-6 py-3 text-sm font-medium text-slate-400">Тип</th>
              <th className="text-left px-6 py-3 text-sm font-medium text-slate-400">Статус</th>
              <th className="text-left px-6 py-3 text-sm font-medium text-slate-400">Находок</th>
              <th className="text-left px-6 py-3 text-sm font-medium text-slate-400">Дата</th>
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
                  <td className="px-6 py-4">
                    <Link href={`/scans/${scan.id}`} className="font-medium hover:text-blue-400 transition-colors font-mono">
                      {scan.target}
                    </Link>
                  </td>
                  <td className="px-6 py-4 text-sm text-slate-300">{SCAN_TYPE_LABELS[scan.scan_type] || scan.scan_type}</td>
                  <td className="px-6 py-4">
                    <span className={`px-2.5 py-1 rounded-full text-xs font-medium text-white ${STATUS_COLORS[scan.status] || ''}`}>
                      {STATUS_LABELS[scan.status] || scan.status}
                    </span>
                  </td>
                  <td className="px-6 py-4 font-mono text-sm">{scan.findings_count}</td>
                  <td className="px-6 py-4 text-sm text-slate-400">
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
              className="px-3 py-1 bg-[#0d1220] border border-[#1f2937] rounded text-sm disabled:opacity-40"
            >
              ← Назад
            </button>
            <span className="px-3 py-1 text-sm text-slate-400">Стр. {page}</span>
            <button
              disabled={page * data.page_size >= data.total}
              onClick={() => setPage(p => p + 1)}
              className="px-3 py-1 bg-[#0d1220] border border-[#1f2937] rounded text-sm disabled:opacity-40"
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
