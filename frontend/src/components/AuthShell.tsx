"use client";

import { useEffect, useState } from 'react';
import { ShieldCheck, LockKeyhole } from 'lucide-react';
import { api } from '@/lib/api';
import Sidebar from './Sidebar';
import TopBar from './TopBar';

export default function AuthShell({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<'loading' | 'login' | 'ready'>('loading');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [otp, setOtp] = useState('');
  const [error, setError] = useState('');
  useEffect(() => { api.auth.me().then(() => setState('ready')).catch(() => setState('login')); }, []);
  async function submit(e: React.FormEvent) {
    e.preventDefault(); setError('');
    try { await api.auth.login(username, password, otp); setState('ready'); }
    catch (e: any) { setError(e.message || 'Не удалось войти'); }
  }
  if (state === 'loading') return <div className="flex h-screen items-center justify-center bg-[#080c14] text-slate-400">Проверка защищённой сессии…</div>;
  if (state === 'login') return <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(circle_at_top,#10213b_0,#080c14_46%)] p-6"><form onSubmit={submit} className="w-full max-w-[420px] rounded-2xl border border-slate-700/70 bg-[#0d1422]/95 p-8 shadow-2xl shadow-black/50"><div className="mb-7 flex items-center gap-3"><div className="rounded-xl bg-cyan-500/15 p-3 text-cyan-400"><ShieldCheck size={28}/></div><div><h1 className="text-xl font-semibold text-white">XENO Security Center</h1><p className="text-xs text-slate-500">Защищённый контур управления</p></div></div><label className="mb-2 block text-xs font-medium uppercase tracking-wider text-slate-400">Пользователь</label><input autoComplete="username" value={username} onChange={e=>setUsername(e.target.value)} className="mb-4 w-full rounded-lg border border-slate-700 bg-[#080d17] px-4 py-3 text-white outline-none focus:border-cyan-500" required/><label className="mb-2 block text-xs font-medium uppercase tracking-wider text-slate-400">Пароль</label><input type="password" autoComplete="current-password" value={password} onChange={e=>setPassword(e.target.value)} className="mb-4 w-full rounded-lg border border-slate-700 bg-[#080d17] px-4 py-3 text-white outline-none focus:border-cyan-500" required/><label className="mb-2 block text-xs font-medium uppercase tracking-wider text-slate-400">Код MFA <span className="normal-case text-slate-600">(если включён)</span></label><input inputMode="numeric" maxLength={6} value={otp} onChange={e=>setOtp(e.target.value.replace(/\D/g,''))} className="w-full rounded-lg border border-slate-700 bg-[#080d17] px-4 py-3 font-mono text-white outline-none focus:border-cyan-500"/>{error&&<p className="mt-4 rounded-lg border border-red-900/60 bg-red-950/40 p-3 text-sm text-red-300">{error}</p>}<button className="mt-6 flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 py-3 font-semibold text-slate-950 hover:bg-cyan-400"><LockKeyhole size={17}/>Войти</button></form></div>;
  return <><TopBar/><div className="flex flex-1 overflow-hidden"><Sidebar/><main className="flex-1 overflow-y-auto p-4 lg:p-5">{children}</main></div><footer className="flex h-8 shrink-0 items-center border-t border-[#1f2937] bg-[#0d1220] px-4 text-[11px] text-[#6b7280]"><span className="mr-2 h-1.5 w-1.5 rounded-full bg-[#22c55e]"/>Мониторинг активен<span className="ml-auto font-mono">XENO Security · локальный контур</span></footer></>;
}
