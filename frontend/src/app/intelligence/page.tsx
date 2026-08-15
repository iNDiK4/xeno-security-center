'use client';

import {useState} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {BookOpenCheck,Database,RefreshCw,Search,ShieldAlert,Upload} from 'lucide-react';
import {intelligence} from '@/lib/api';

export default function IntelligencePage(){
 const [search,setSearch]=useState('');
 const [busy,setBusy]=useState(false);
 const [message,setMessage]=useState('');
 const qc=useQueryClient();
 const status=useQuery({queryKey:['intel-status'],queryFn:intelligence.status});
 const list=useQuery({queryKey:['intel-list',search],queryFn:()=>intelligence.list(search)});
 async function refresh(){setBusy(true);setMessage('');try{const r=await intelligence.refresh();setMessage(`Обновлено записей: ${r.updated}`);await qc.invalidateQueries()}catch(e:any){setMessage(e.message)}finally{setBusy(false)}}
 async function upload(file?:File){if(!file)return;setBusy(true);setMessage('');try{const r=await intelligence.uploadBdu(file);setMessage(`Импортировано соответствий БДУ: ${r.imported}`);await qc.invalidateQueries()}catch(e:any){setMessage(e.message)}finally{setBusy(false)}}
 const s=status.data||{};
 const rows=list.data?.items||[];
 return <div className="mx-auto max-w-[1680px] space-y-5">
  <header className="flex flex-wrap items-end justify-between gap-4"><div><div className="eyebrow">Vulnerability intelligence</div><h1>Контекст уязвимостей</h1><p>NVD · CVSS v4 · FIRST EPSS · CISA KEV · БДУ ФСТЭК</p></div><div className="flex gap-2"><label className="btn-secondary cursor-pointer"><Upload size={15}/>Импорт БДУ<input type="file" accept=".csv,.xlsx" className="hidden" onChange={e=>upload(e.target.files?.[0])}/></label><button onClick={refresh} disabled={busy} className="btn-primary"><RefreshCw size={15} className={busy?'animate-spin':''}/>Обновить фиды</button></div></header>
  <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5"><Metric icon={Database} label="Определения" value={s.definitions}/><Metric icon={BookOpenCheck} label="CVSS v4" value={s.cvss_v4}/><Metric icon={ShieldAlert} label="CISA KEV" value={s.kev} danger/><Metric icon={Database} label="С оценкой EPSS" value={s.with_epss}/><Metric icon={BookOpenCheck} label="Связано с БДУ" value={s.bdu}/></section>
  {message&&<div className="rounded-md border border-sky-500/20 bg-sky-500/[.06] p-3 text-xs text-sky-200">{message}</div>}
  <section className="panel overflow-hidden"><div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.06] p-4"><div><h2 className="text-[13px] font-semibold text-white">Каталог CVE</h2><p className="mt-1 text-xs text-slate-600">Корреляция международных и российских источников угроз</p></div><div className="relative w-full sm:w-80"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-600"/><input value={search} onChange={e=>setSearch(e.target.value)} placeholder="CVE-ID или описание…" className="input w-full pl-9"/></div></div>
   <div className="overflow-x-auto"><div className="min-w-[940px]"><div className="table-head grid grid-cols-[145px_90px_100px_80px_145px_1fr] px-4 py-3"><span>CVE</span><span>CVSS</span><span>EPSS</span><span>KEV</span><span>БДУ</span><span>Описание</span></div>{list.isLoading?<div className="p-8 text-center text-xs text-slate-600">Загрузка базы уязвимостей…</div>:rows.length===0?<div className="empty-state m-4">По заданному фильтру записей нет.</div>:rows.map((v:any)=><div key={v.cve_id} className="grid grid-cols-[145px_90px_100px_80px_145px_1fr] items-center border-t border-white/[.05] px-4 py-3 text-xs hover:bg-white/[.015]"><span className="font-mono font-semibold text-sky-300">{v.cve_id}</span><span className="font-mono text-slate-200">{v.cvss_score??'—'} <small className="text-slate-600">v{v.cvss_version||'?'}</small></span><span className="font-mono text-slate-400">{v.epss_score!=null?`${(v.epss_score*100).toFixed(1)}%`:'—'}</span><span>{v.kev_active?<span className="rounded border border-red-500/20 bg-red-500/[.07] px-1.5 py-1 text-[10px] font-semibold text-red-300">ACTIVE</span>:<span className="text-slate-700">—</span>}</span><span className="font-mono text-amber-300">{v.bdu_id||'—'}</span><span className="truncate pr-4 text-slate-500" title={v.bdu_description||v.description}>{v.bdu_description||v.description||'Нет описания'}</span></div>)}</div></div>
  </section>
 </div>;
}

function Metric({icon:Icon,label,value,danger=false}:{icon:any,label:string,value:any,danger?:boolean}){return <div className="metric-card"><div className="flex items-center justify-between"><span className="text-[10px] uppercase tracking-wider text-slate-600">{label}</span><Icon size={15} className={danger?'text-red-400':'text-sky-500'}/></div><b className={`mt-2 block font-mono text-2xl ${danger&&value?'text-red-400':'text-white'}`}>{value??'—'}</b></div>}
