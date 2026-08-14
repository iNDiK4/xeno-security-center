"use client";

import { useState, useEffect, useRef } from 'react';
import { X, Loader, AlertTriangle, CheckCircle2, Radar, Server, Network, Globe, Bug, Rocket, History, CalendarClock } from 'lucide-react';
import { api } from '@/lib/api';

interface ScanModalProps {
  onClose: () => void;
  initialTarget?: string;
}

const SCAN_TYPES = [
  { value: 'discovery', label: 'Обнаружение', desc: 'Быстрое обнаружение хостов (Nmap -sn)', icon: Radar },
  { value: 'fingerprint', label: 'Определение сервисов', desc: 'Версии и CPE на хостах (Nmap -sV)', icon: Server },
  { value: 'full', label: 'Полный скан', desc: 'Обнаружение + сервисы + Nuclei + Trivy', icon: Rocket },
  { value: 'network_scan', label: 'Скан сети', desc: 'Полное сканирование подсети', icon: Network },
  { value: 'web_scan', label: 'Веб-скан', desc: 'OWASP ZAP baseline для веб-ресурса', icon: Globe },
  { value: 'host_scan', label: 'Скан хоста', desc: 'Глубокий скан одного хоста', icon: Bug },
];

const RECENT_TARGETS_KEY = 'xeno_recent_targets';

function getRecentTargets(): string[] {
  try {
    return JSON.parse(localStorage.getItem(RECENT_TARGETS_KEY) || '[]');
  } catch {
    return [];
  }
}

function saveRecentTarget(t: string) {
  try {
    const list = [t, ...getRecentTargets().filter(x => x !== t)].slice(0, 5);
    localStorage.setItem(RECENT_TARGETS_KEY, JSON.stringify(list));
  } catch { /* noop */ }
}

function validateTarget(target: string): { valid: boolean; error?: string } {
  const t = target.trim();
  if (!t) return { valid: false, error: 'Укажите цель сканирования' };
  // CIDR
  if (t.includes('/')) {
    const cidrRe = /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/;
    if (!cidrRe.test(t)) return { valid: false, error: 'Неверный формат CIDR (пример: 192.168.1.0/24)' };
    const [ip, bits] = t.split('/');
    const octets = ip.split('.').map(Number);
    if (octets.some(o => o < 0 || o > 255)) return { valid: false, error: 'IP-адрес вне диапазона 0-255' };
    const prefix = parseInt(bits, 10);
    if (prefix < 8 || prefix > 32) return { valid: false, error: 'Префикс должен быть от /8 до /32 (слишком широкая подсеть опасна)' };
    return { valid: true };
  }
  // IP
  const ipRe = /^(\d{1,3}\.){3}\d{1,3}$/;
  if (ipRe.test(t)) {
    const octets = t.split('.').map(Number);
    if (octets.some(o => o < 0 || o > 255)) return { valid: false, error: 'IP-адрес вне диапазона 0-255' };
    return { valid: true };
  }
  // Hostname / domain
  const hostRe = /^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$/;
  if (hostRe.test(t)) return { valid: true };
  return { valid: false, error: 'Цель должна быть IP, CIDR или доменом' };
}

export default function ScanModal({ onClose, initialTarget = '' }: ScanModalProps) {
  const [target, setTarget] = useState(initialTarget);
  const [scanType, setScanType] = useState('full');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [fieldError, setFieldError] = useState('');
  const [showRecent, setShowRecent] = useState(false);
  const [schedule, setSchedule] = useState(false);
  const [policies,setPolicies]=useState<any[]>([]);
  const [policyId,setPolicyId]=useState('');
  const modalRef = useRef<HTMLDivElement>(null);

  const validation = validateTarget(target);

  useEffect(() => {
    api.scans.policies().then(setPolicies).catch(()=>setPolicies([]));
  }, []);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [onClose]);

  useEffect(() => {
    if (target.trim() && !validation.valid) {
      setFieldError(validation.error || '');
    } else {
      setFieldError('');
    }
  }, [target, validation.valid, validation.error]);

  const selectRecent = (t: string) => {
    setTarget(t);
    setShowRecent(false);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!target.trim()) { setFieldError('Укажите цель сканирования'); return; }
    if (!validation.valid) { setFieldError(validation.error || 'Неверная цель'); return; }
    setError('');
    setFieldError('');
    setSubmitting(true);
    try {
      await api.scans.create({ target: target.trim(), scan_type: scanType, policy_id:policyId||undefined, config: schedule ? { scheduled: true } : undefined });
      saveRecentTarget(target.trim());
      onClose();
    } catch (err: any) {
      setError(err.message || 'Ошибка создания скана');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Новый скан"
    >
      <div
        ref={modalRef}
        className="bg-[#111c2e] border border-[#1f2937] rounded-2xl p-6 w-full max-w-lg shadow-2xl max-h-[90vh] overflow-y-auto"
        onClick={e => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between mb-1">
          <h2 className="text-xl font-bold text-white">Новый скан</h2>
          <button onClick={onClose} aria-label="Закрыть" className="text-slate-500 hover:text-slate-200 transition-colors">
            <X size={18} />
          </button>
        </div>
        <p className="text-xs text-slate-500 mb-5">Запуск сканирования цели через конвейер Nmap → Nuclei → Trivy</p>

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          {/* Target */}
          <div>
            <label htmlFor="scan-target" className="block text-sm text-slate-400 mb-1.5">Цель</label>
            <div className="relative">
              <input
                id="scan-target"
                type="text"
                value={target}
                onChange={e => setTarget(e.target.value)}
                onFocus={() => setShowRecent(true)}
                onBlur={() => setTimeout(() => setShowRecent(false), 200)}
                placeholder="IP, CIDR или домен (напр. 192.168.1.0/24)"
                className={`w-full bg-[#0b1322] border rounded-lg px-4 py-2.5 text-white placeholder-slate-600 focus:outline-none transition-colors ${
                  fieldError
                    ? 'border-red-500 focus:border-red-400'
                    : target.trim() && validation.valid
                      ? 'border-green-500/50 focus:border-green-400'
                      : 'border-[#1e293b] focus:border-blue-500'
                }`}
                autoFocus
                autoComplete="off"
              />
              <div className="absolute right-3 top-1/2 -translate-y-1/2">
                {target.trim() && validation.valid && <CheckCircle2 size={16} className="text-green-500" />}
                {target.trim() && !validation.valid && <AlertTriangle size={16} className="text-red-500" />}
              </div>
              {showRecent && getRecentTargets().length > 0 && (
                <div className="absolute z-10 w-full mt-1 bg-[#0b1322] border border-[#1e293b] rounded-lg shadow-xl py-1">
                  <div className="px-3 py-1.5 text-[10px] text-slate-500 uppercase tracking-wider flex items-center gap-1.5">
                    <History size={10} /> Недавние цели
                  </div>
                  {getRecentTargets().map(t => (
                    <button
                      key={t}
                      type="button"
                      onMouseDown={() => selectRecent(t)}
                      className="w-full text-left px-3 py-1.5 text-sm text-slate-300 hover:bg-[#1e293b] font-mono"
                    >
                      {t}
                    </button>
                  ))}
                </div>
              )}
            </div>
            {fieldError && <p className="text-red-400 text-xs mt-1.5 flex items-center gap-1"><AlertTriangle size={11} /> {fieldError}</p>}
            {!fieldError && target.trim() && validation.valid && (
              <p className="text-green-500/70 text-xs mt-1.5 flex items-center gap-1"><CheckCircle2 size={11} /> Цель в допустимом формате</p>
            )}
          </div>

          {/* Scan type — select with descriptions */}
          <div>
            <label htmlFor="scan-policy" className="block text-sm text-slate-400 mb-1.5">Политика</label>
            <select id="scan-policy" value={policyId} onChange={e=>{const id=e.target.value;setPolicyId(id);const p=policies.find(x=>x.id===id);if(p)setScanType(p.scan_type)}} className="w-full bg-[#0b1322] border border-[#1e293b] rounded-lg px-4 py-2.5 text-white focus:outline-none focus:border-cyan-500">
              <option value="">Автоматическая по типу задачи</option>{policies.map(p=><option key={p.id} value={p.id}>{p.name} · {p.engines.join(' → ')}</option>)}
            </select>
            {policyId&&<p className="mt-1.5 text-xs text-slate-500">{policies.find(x=>x.id===policyId)?.description}</p>}
          </div>

          <div>
            <label htmlFor="scan-type" className="block text-sm text-slate-400 mb-1.5">Тип сканирования</label>
            <select
              id="scan-type"
              value={scanType}
              onChange={e => setScanType(e.target.value)}
              className="w-full bg-[#0b1322] border border-[#1e293b] rounded-lg px-4 py-2.5 text-white focus:outline-none focus:border-blue-500 transition-colors"
            >
              {SCAN_TYPES.map(t => (
                <option key={t.value} value={t.value}>{t.label} — {t.desc}</option>
              ))}
            </select>
            <p className="text-xs text-slate-500 mt-1.5">
              {SCAN_TYPES.find(t => t.value === scanType)?.desc}
            </p>
          </div>

          {/* Schedule option */}
          <label className="flex items-center gap-2.5 text-sm text-slate-300 cursor-pointer select-none bg-[#0b1322] border border-[#1e293b] rounded-lg px-4 py-3">
            <input
              type="checkbox"
              checked={schedule}
              onChange={e => setSchedule(e.target.checked)}
              className="w-4 h-4 accent-blue-500"
            />
            <CalendarClock size={15} className="text-slate-500" />
            <span>Запланировать (постановка в очередь)</span>
          </label>

          {/* Error banner */}
          {error && (
            <div className="flex items-center gap-2 bg-red-900/30 border border-red-800 rounded-lg px-4 py-3 text-red-400 text-sm" role="alert">
              <AlertTriangle size={15} className="shrink-0" />
              {error}
            </div>
          )}

          {/* Actions */}
          <div className="flex justify-end gap-3 pt-2">
            <button type="button" onClick={onClose} className="px-4 py-2 rounded-lg border border-[#1e293b] text-slate-300 hover:bg-[#1e293b] transition-colors">
              Отмена
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-6 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-medium disabled:opacity-50 disabled:cursor-wait transition-colors flex items-center gap-2"
            >
              {submitting ? <><Loader size={14} className="animate-spin" /> Запуск...</> : <><Rocket size={14} /> Запустить скан</>}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
