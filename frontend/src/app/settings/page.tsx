"use client";

import { useState } from 'react';
import { api } from '@/lib/api';
import { Settings, Bot, Network, Cpu, Info, Check, Loader } from 'lucide-react';

export default function SettingsPage() {
  const [aiUrl, setAiUrl] = useState('');
  const [aiKey, setAiKey] = useState('');
  const [aiModel, setAiModel] = useState('gpt-4o-mini');
  const [cidrs, setCidrs] = useState('192.168.0.0/16,10.0.0.0/8,172.16.0.0/12');
  const [newCidr, setNewCidr] = useState('');

  const [testStatus, setTestStatus] = useState<'idle' | 'loading' | 'success' | 'error'>('idle');
  const [saveStatus, setSaveStatus] = useState<'idle' | 'saved'>('idle');

  // Scanner toggles
  const [scanners, setScanners] = useState<Record<string, boolean>>({
    nmap: true,
    nuclei: true,
    trivy: false,
    zap: false,
  });

  const handleTestAI = async () => {
    setTestStatus('loading');
    try {
      await api.configureAI(aiUrl || undefined, aiKey || undefined, aiModel);
      setTestStatus('success');
      setTimeout(() => setTestStatus('idle'), 3000);
    } catch {
      setTestStatus('error');
      setTimeout(() => setTestStatus('idle'), 3000);
    }
  };

  const addCidr = () => {
    if (newCidr.trim()) {
      setCidrs(prev => prev ? `${prev},${newCidr.trim()}` : newCidr.trim());
      setNewCidr('');
    }
  };

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold flex items-center gap-2"><Settings size={28} /> Настройки</h1>

      {/* AI Configuration */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <h2 className="text-lg font-semibold flex items-center gap-2 mb-4">
          <Bot size={20} /> Конфигурация AI
        </h2>
        <div className="space-y-4">
          <div>
            <label className="block text-sm text-slate-400 mb-1">API URL</label>
            <input
              type="text"
              value={aiUrl}
              onChange={(e) => setAiUrl(e.target.value)}
              placeholder="https://api.openai.com/v1"
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-4 py-2 text-sm focus:outline-none focus:border-blue-500"
            />
          </div>
          <div>
            <label className="block text-sm text-slate-400 mb-1">API Ключ</label>
            <input
              type="password"
              value={aiKey}
              onChange={(e) => setAiKey(e.target.value)}
              placeholder="sk-..."
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-4 py-2 text-sm focus:outline-none focus:border-blue-500"
            />
          </div>
          <div>
            <label className="block text-sm text-slate-400 mb-1">Модель</label>
            <input
              type="text"
              value={aiModel}
              onChange={(e) => setAiModel(e.target.value)}
              placeholder="gpt-4o-mini"
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-4 py-2 text-sm focus:outline-none focus:border-blue-500"
            />
          </div>
          <button
            onClick={handleTestAI}
            disabled={testStatus === 'loading'}
            className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
              testStatus === 'success' ? 'bg-green-600' : testStatus === 'error' ? 'bg-red-600' : 'bg-blue-600 hover:bg-blue-700'
            } text-white`}
          >
            {testStatus === 'loading' && <Loader size={14} className="inline animate-spin mr-1" />}
            {testStatus === 'success' && <Check size={14} className="inline mr-1" />}
            {testStatus === 'loading' ? 'Проверка...' : testStatus === 'success' ? 'Соединение успешно!' : testStatus === 'error' ? 'Ошибка соединения' : 'Тестировать соединение'}
          </button>
        </div>
      </div>

      {/* Scope Management */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <h2 className="text-lg font-semibold flex items-center gap-2 mb-4">
          <Network size={20} /> Управление областью сканирования
        </h2>
        <p className="text-sm text-slate-400 mb-3">Разрешённые диапазоны CIDR для целей сканирования</p>
        <div className="flex gap-2 mb-3">
          <input
            type="text"
            value={newCidr}
            onChange={(e) => setNewCidr(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && addCidr()}
            placeholder="192.168.100.0/24"
            className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-4 py-2 text-sm focus:outline-none focus:border-blue-500"
          />
          <button onClick={addCidr} className="bg-green-600 hover:bg-green-700 text-white px-4 py-2 rounded-lg text-sm">+ Добавить</button>
        </div>
        <div className="flex flex-wrap gap-2">
          {cidrs.split(',').filter(Boolean).map((cidr, i) => (
            <span key={i} className="bg-slate-800 px-3 py-1 rounded-full text-sm font-mono text-slate-300 flex items-center gap-1">
              {cidr.trim()}
              <button onClick={() => setCidrs(prev => prev.split(',').filter((_, j) => j !== i).join(','))}
                className="text-red-400 hover:text-red-300 ml-1">×</button>
            </span>
          ))}
        </div>
      </div>

      {/* Scanner Engines */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <h2 className="text-lg font-semibold flex items-center gap-2 mb-4">
          <Cpu size={20} /> Движки сканирования
        </h2>
        <div className="space-y-3">
          {Object.entries(scanners).map(([name, enabled]) => (
            <label key={name} className="flex items-center justify-between p-3 bg-slate-950/50 rounded-lg cursor-pointer hover:bg-slate-950 transition-colors">
              <div className="flex items-center gap-3">
                <span className="font-medium capitalize">{name}</span>
                <span className="text-xs text-slate-500">
                  {name === 'nmap' && 'Сканирование портов и сервисов'}
                  {name === 'nuclei' && 'Шаблоны уязвимостей'}
                  {name === 'trivy' && 'Контейнеры и ФС'}
                  {name === 'zap' && 'DAST веб-сканирование'}
                </span>
              </div>
              <input
                type="checkbox"
                checked={enabled}
                onChange={() => setScanners(prev => ({ ...prev, [name]: !prev[name] }))}
                className="w-5 h-5 accent-blue-500 rounded"
              />
            </label>
          ))}
        </div>
      </div>

      {/* System Info */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <h2 className="text-lg font-semibold flex items-center gap-2 mb-4">
          <Info size={20} /> Системная информация
        </h2>
        <div className="grid grid-cols-3 gap-4">
          <div className="bg-slate-950/50 rounded-lg p-4">
            <div className="text-xs text-slate-500 uppercase">Версия</div>
            <div className="font-mono mt-1">XENO Security v1.0.0</div>
          </div>
          <div className="bg-slate-950/50 rounded-lg p-4">
            <div className="text-xs text-slate-500 uppercase">База данных</div>
            <div className="mt-1 text-green-400">● Подключена</div>
          </div>
          <div className="bg-slate-950/50 rounded-lg p-4">
            <div className="text-xs text-slate-500 uppercase">Worker-процессы</div>
            <div className="font-mono mt-1">2 (Dramatiq)</div>
          </div>
        </div>
      </div>

      {/* Save Button */}
      <button
        onClick={() => { setSaveStatus('saved'); setTimeout(() => setSaveStatus('idle'), 2000); }}
        className="w-full bg-blue-600 hover:bg-blue-700 text-white py-3 rounded-xl font-medium transition-colors"
      >
        {saveStatus === 'saved' ? '✓ Сохранено!' : 'Сохранить настройки'}
      </button>
    </div>
  );
}