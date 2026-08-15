'use client';

import {useState} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {Copy,PowerOff,RadioTower,Satellite,ShieldCheck} from 'lucide-react';
import {collectors} from '@/lib/api';

export default function CollectorsPage(){
 const qc=useQueryClient();
 const [name,setName]=useState('');
 const [token,setToken]=useState('');
 const [message,setMessage]=useState('');
 const {data=[],isLoading}=useQuery({queryKey:['collectors'],queryFn:collectors.list,refetchInterval:30000});
 const active=data.filter((item:any)=>item.active).length;
 const create=async(e:React.FormEvent)=>{e.preventDefault();setMessage('');try{const x=await collectors.createEnrollment(name);setToken(x.enrollment_token);setName('');setMessage('Одноразовый токен действует 30 минут и больше не будет показан.')}catch(err:any){setMessage(err.message)}};
 const revoke=async(id:string)=>{await collectors.revoke(id);await qc.invalidateQueries({queryKey:['collectors']})};
 return <div className="mx-auto max-w-[1680px] space-y-5">
  <header><div className="eyebrow">Distributed collection</div><h1>Коллекторы площадок</h1><p>Безопасная регистрация удалённых сенсоров и приём нормализованных наблюдений из изолированных сегментов.</p></header>
  <section className="grid gap-3 sm:grid-cols-3">
   <Metric icon={Satellite} label="Всего коллекторов" value={data.length}/>
   <Metric icon={ShieldCheck} label="Активно" value={active} tone="text-emerald-400"/>
   <Metric icon={RadioTower} label="Интервал контроля" value="30 сек"/>
  </section>
  <section className="grid gap-5 xl:grid-cols-[420px_1fr]">
   <form onSubmit={create} className="panel p-5"><h2 className="mb-4 flex items-center gap-2 text-[13px] font-semibold text-white"><RadioTower size={17} className="text-sky-400"/>Новая регистрация</h2><div className="space-y-3"><label className="text-[10px] uppercase tracking-wider text-slate-600">Идентификатор площадки</label><input required pattern="[A-Za-z0-9_.-]{3,150}" className="input w-full" placeholder="site-moscow-01" value={name} onChange={e=>setName(e.target.value)}/><button className="btn-primary w-full">Создать токен</button>{token&&<div className="rounded-md border border-amber-500/20 bg-amber-500/[.06] p-3"><div className="flex gap-2"><code className="min-w-0 flex-1 break-all text-xs text-amber-200">{token}</code><button type="button" title="Копировать" onClick={()=>navigator.clipboard.writeText(token)} className="icon-button text-amber-300"><Copy size={15}/></button></div></div>}{message&&<p className="text-xs leading-5 text-slate-500">{message}</p>}</div></form>
   <div className="panel overflow-hidden"><div className="table-head grid grid-cols-[1fr_130px_170px_110px] px-4 py-3"><span>Коллектор</span><span>Версия</span><span>Последний сигнал</span><span>Статус</span></div>{isLoading?<p className="p-5 text-sm text-slate-500">Загрузка…</p>:data.length===0?<div className="empty-state m-4">Коллекторы ещё не зарегистрированы.</div>:data.map((x:any)=><div key={x.id} className="grid grid-cols-[1fr_130px_170px_110px] items-center border-t border-white/[.05] px-4 py-3 text-sm hover:bg-white/[.015]"><div className="min-w-0"><b className="text-slate-200">{x.name}</b><p className="truncate text-xs text-slate-600">{(x.capabilities||[]).join(', ')||'возможности не заявлены'}</p></div><span className="font-mono text-xs text-slate-400">{x.version||'—'}</span><span className="text-xs text-slate-500">{x.last_seen_at?new Date(x.last_seen_at).toLocaleString('ru-RU'):'—'}</span><span className="flex items-center gap-2">{x.active?<span className="text-xs text-emerald-400">активен</span>:<span className="text-xs text-slate-600">отозван</span>}{x.active&&<button title="Отозвать" onClick={()=>revoke(x.id)} className="text-red-400"><PowerOff size={14}/></button>}</span></div>)}</div>
  </section>
 </div>;
}

function Metric({icon:Icon,label,value,tone='text-white'}:{icon:any,label:string,value:any,tone?:string}){return <div className="metric-card"><div className="flex items-center justify-between"><span className="text-[10px] uppercase tracking-wider text-slate-600">{label}</span><Icon size={15} className="text-sky-500"/></div><b className={`mt-2 block font-mono text-2xl ${tone}`}>{value}</b></div>}
