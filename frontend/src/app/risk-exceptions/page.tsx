'use client';

import {useState} from 'react';
import Link from 'next/link';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {CheckCircle2,ClipboardCheck,Clock3,ShieldX,XCircle} from 'lucide-react';
import {riskExceptions} from '@/lib/api';

const labels:Record<string,string>={pending:'Ожидает решения',approved:'Согласовано',rejected:'Отклонено',expired:'Истекло',cancelled:'Отменено'};
const badge:Record<string,string>={pending:'border-amber-500/20 bg-amber-500/[.07] text-amber-300',approved:'border-emerald-500/20 bg-emerald-500/[.07] text-emerald-300',rejected:'border-red-500/20 bg-red-500/[.07] text-red-300',expired:'border-slate-500/20 bg-slate-500/[.07] text-slate-400',cancelled:'border-slate-500/20 bg-slate-500/[.07] text-slate-400'};

export default function RiskExceptionsPage(){
 const qc=useQueryClient();
 const [status,setStatus]=useState('');
 const [note,setNote]=useState<Record<string,string>>({});
 const [error,setError]=useState('');
 const {data=[],isLoading}=useQuery({queryKey:['risk-exceptions',status],queryFn:()=>riskExceptions.list(status)});
 const review=async(id:string,decision:'approved'|'rejected')=>{setError('');try{await riskExceptions.review(id,decision,note[id]||'Решение принято ответственным за риск');await qc.invalidateQueries({queryKey:['risk-exceptions']})}catch(e:any){setError(e.message)}};
 const pending=data.filter((x:any)=>x.status==='pending').length;
 const approved=data.filter((x:any)=>x.status==='approved').length;
 return <div className="mx-auto max-w-[1680px] space-y-5">
  <header className="flex flex-wrap items-end justify-between gap-4"><div><div className="eyebrow">Risk governance</div><h1>Исключения риска</h1><p>Независимое согласование, обоснование и автоматическое истечение принятого риска.</p></div><select className="input" value={status} onChange={e=>setStatus(e.target.value)}><option value="">Все статусы</option><option value="pending">Ожидают решения</option><option value="approved">Согласованы</option><option value="rejected">Отклонены</option><option value="expired">Истекли</option></select></header>
  <section className="grid gap-3 sm:grid-cols-3"><Metric icon={ClipboardCheck} label="Всего запросов" value={data.length}/><Metric icon={Clock3} label="Ожидают решения" value={pending} tone="text-amber-300"/><Metric icon={ShieldX} label="Принятый риск" value={approved} tone="text-emerald-400"/></section>
  {error&&<div className="rounded-md border border-red-500/20 bg-red-500/[.06] p-3 text-xs text-red-300">{error}</div>}
  <section className="space-y-3">{isLoading?<div className="panel p-8 text-center text-xs text-slate-600">Загрузка реестра…</div>:data.length===0?<div className="empty-state">Запросов нет. Создать исключение можно из карточки находки.</div>:data.map((x:any)=><article key={x.id} className="panel p-5"><div className="flex flex-wrap items-start justify-between gap-3"><div className="min-w-0"><Link href={`/findings/${x.finding_id}`} className="text-sm font-semibold text-sky-300 hover:text-sky-200">{x.finding_title||x.finding_id}</Link><p className="mt-2 text-xs leading-5 text-slate-400">{x.reason}</p></div><span className={`shrink-0 rounded border px-2 py-1 text-[10px] font-semibold uppercase tracking-wider ${badge[x.status]||badge.expired}`}>{labels[x.status]||x.status}</span></div><div className="mt-4 grid gap-2 border-t border-white/[.05] pt-3 text-[10px] uppercase tracking-wider text-slate-600 md:grid-cols-3"><span>Запросил: <b className="normal-case text-slate-400">{x.requester}</b></span><span>Действует до: <b className="normal-case text-slate-400">{new Date(x.expires_at).toLocaleString('ru-RU')}</b></span><span>{x.reviewer?<>Рассмотрел: <b className="normal-case text-slate-400">{x.reviewer}</b></>:'Решение не принято'}</span></div>{x.status==='pending'&&<div className="mt-4 flex flex-wrap gap-2"><input className="input min-w-[260px] flex-1" placeholder="Комментарий к решению" value={note[x.id]||''} onChange={e=>setNote({...note,[x.id]:e.target.value})}/><button onClick={()=>review(x.id,'approved')} className="btn-secondary text-emerald-300"><CheckCircle2 size={15}/>Согласовать</button><button onClick={()=>review(x.id,'rejected')} className="btn-secondary text-red-300"><XCircle size={15}/>Отклонить</button></div>}</article>)}</section>
 </div>;
}

function Metric({icon:Icon,label,value,tone='text-white'}:{icon:any,label:string,value:number,tone?:string}){return <div className="metric-card"><div className="flex items-center justify-between"><span className="text-[10px] uppercase tracking-wider text-slate-600">{label}</span><Icon size={15} className="text-sky-500"/></div><b className={`mt-2 block font-mono text-2xl ${tone}`}>{value}</b></div>}
