'use client';
import Link from 'next/link';
import {useQuery} from '@tanstack/react-query';
import {Activity,AlertTriangle,ArrowUpRight,Database,HardDrive,Network,Radar,Server,ShieldAlert,ShieldCheck} from 'lucide-react';
import {api,securitySettings} from '@/lib/api';

const sev:{[key:string]:string}={critical:'#fb7185',high:'#fb923c',medium:'#facc15',low:'#38bdf8',info:'#64748b'};
const labels:{[key:string]:string}={critical:'Критические',high:'Высокие',medium:'Средние',low:'Низкие',info:'Инфо'};
const checkLabels:{[key:string]:string}={postgresql:'PostgreSQL',redis:'Очередь Redis',scan_pipeline:'Конвейер сканирования',greenbone:'Greenbone',artifact_storage:'Хранилище',backup:'Резервные копии'};

function age(value:string){const sec=(Date.now()-new Date(value).getTime())/1000;if(sec<60)return 'только что';if(sec<3600)return `${Math.floor(sec/60)} мин назад`;if(sec<86400)return `${Math.floor(sec/3600)} ч назад`;return new Date(value).toLocaleDateString('ru-RU')}
function stateLabel(v:string){return v==='completed'?'Завершён':v==='running'?'Выполняется':v==='pending'?'В очереди':v==='failed'?'Ошибка':'Отменён'}

export default function MonitoringPage(){
 const summary=useQuery({queryKey:['dashboard-summary'],queryFn:api.getDashboardSummary,refetchInterval:30000});
 const trend=useQuery({queryKey:['risk-trend'],queryFn:api.getRiskTrend,refetchInterval:60000});
 const vulnerable=useQuery({queryKey:['top-vulnerable'],queryFn:api.getTopVulnerable,refetchInterval:60000});
 const health=useQuery({queryKey:['system-health'],queryFn:securitySettings.systemHealth,refetchInterval:30000});
 const scans=useQuery({queryKey:['dashboard-scans'],queryFn:()=>api.scans.list({page:1,limit:100}),refetchInterval:15000});
 const s=summary.data,risk=s?.risk_distribution||{},active=(scans.data?.items||[]).filter((x:any)=>x.status==='running'||x.status==='pending').length;
 const trendRows:any[]=trend.data||[], vulnerableRows:any[]=vulnerable.data||[];
 const maxTrend=Math.max(1,...trendRows.map((x:any)=>x.avg_risk||0));
 if(summary.isLoading)return <div className="space-y-4"><div className="h-16 animate-pulse rounded-lg bg-white/[.025]"/><div className="grid gap-3 md:grid-cols-4">{[1,2,3,4].map(x=><div key={x} className="h-28 animate-pulse rounded-lg bg-white/[.025]"/>)}</div></div>;
 return <div className="mx-auto max-w-[1680px] space-y-5">
  <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between"><div><div className="eyebrow">Security operations overview</div><h1>Центр управления</h1><p>Сводка состояния инфраструктуры, уязвимостей и конвейера аудита.</p></div><div className="flex items-center gap-2 text-[11px] text-slate-600"><Activity size={13} className="text-emerald-400"/>Обновлено {new Date().toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'})}</div></header>

  <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
   <Metric icon={<Server/>} label="Активы под контролем" value={s?.total_assets||0} note="в едином реестре" href="/assets"/>
   <Metric icon={<ShieldAlert/>} label="Открытые находки" value={s?.total_findings||0} note={`${risk.critical||0} критических`} tone={(risk.critical||0)>0?'danger':'normal'} href="/findings"/>
   <Metric icon={<Radar/>} label="Активные задания" value={active} note={active?'выполняются сейчас':'очередь свободна'} tone={active?'accent':'normal'} href="/scans"/>
   <Metric icon={<Activity/>} label="Средний риск" value={(s?.average_risk_score||0).toFixed(1)} note="по шкале 0–10" tone={(s?.average_risk_score||0)>=7?'danger':'normal'}/>
  </section>

  <section className="grid gap-4 xl:grid-cols-[1.55fr_.85fr]">
   <div className="panel overflow-hidden"><div className="panel-title"><div><b className="text-[13px]">Профиль риска</b><span>Распределение активных находок по критичности</span></div><Link className="text-[11px] text-sky-500 hover:text-sky-300" href="/findings">Все находки →</Link></div><div className="grid gap-5 p-4 lg:grid-cols-[1fr_1.4fr] lg:p-5"><div className="space-y-2">{Object.keys(sev).map(k=>{const count=risk[k]||0,total=Math.max(1,s?.total_findings||0);return <div key={k} className="grid grid-cols-[92px_1fr_38px] items-center gap-3"><span className="text-[11px] text-slate-500">{labels[k]}</span><div className="h-1.5 overflow-hidden rounded-full bg-white/[.05]"><div className="h-full rounded-full" style={{width:`${count/total*100}%`,background:sev[k]}}/></div><b className="text-right font-mono text-[11px] text-slate-300">{count}</b></div>})}</div><div><div className="mb-3 flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-600"><span>Динамика риска · 30 дней</span><span>MAX {maxTrend.toFixed(1)}</span></div><div className="flex h-28 items-end gap-1 border-b border-l border-white/[.07] px-2 pt-3">{trendRows.length?trendRows.map((x:any)=><div key={x.date} title={`${x.date}: ${x.avg_risk}`} className="min-w-1 flex-1 rounded-t-sm bg-sky-400/55 transition hover:bg-sky-300" style={{height:`${Math.max(4,x.avg_risk/maxTrend*100)}%`}}/>):<div className="m-auto text-[11px] text-slate-700">Недостаточно исторических данных</div>}</div></div></div></div>

   <div className="panel overflow-hidden"><div className="panel-title"><div><b className="text-[13px]">Состояние платформы</b><span>Критические внутренние зависимости</span></div><span className={`status ${health.data?.status==='ok'?'ok':'warn'}`}>{health.data?.status==='ok'?'Штатно':'Внимание'}</span></div><div className="divide-y divide-white/[.055]">{Object.entries(health.data?.checks||{}).map(([name,value]:any)=><div key={name} className="flex items-center gap-3 px-4 py-3"><span className={`status-dot ${value.status==='ok'?'status-dot-ok':value.status==='disabled'?'':'status-dot-warn'}`}/><div className="min-w-0 flex-1"><div className="text-[12px] text-slate-300">{checkLabels[name]||name}</div><div className="truncate text-[10px] text-slate-650">{value.detail||value.socket||statusDetail(name,value)}</div></div><span className="font-mono text-[9px] uppercase text-slate-600">{value.status}</span></div>)}</div></div>
  </section>

  <section className="grid gap-4 xl:grid-cols-[1.1fr_.9fr]">
   <div className="panel overflow-hidden"><div className="panel-title"><div><b className="text-[13px]">Последние сканирования</b><span>Исполнение политик и обнаружение рисков</span></div><Link href="/scans" className="icon-button h-7 w-7"><ArrowUpRight size={13}/></Link></div><div className="overflow-x-auto"><table><thead><tr><th>Цель</th><th>Профиль</th><th>Статус</th><th>Находки</th><th>Запуск</th></tr></thead><tbody>{(s?.recent_scans||[]).map((x:any)=><tr key={x.id}><td><Link href={`/scans/${x.id}`} className="font-mono text-sky-400 hover:text-sky-300">{x.target}</Link></td><td className="text-slate-500">{x.scan_type}</td><td><span className={`status ${x.status==='completed'?'ok':x.status==='failed'?'warn':''}`}>{stateLabel(x.status)}</span></td><td className="font-mono">{x.findings_count}</td><td className="text-slate-600">{age(x.created_at)}</td></tr>)}</tbody></table></div></div>
   <div className="panel overflow-hidden"><div className="panel-title"><div><b className="text-[13px]">Наиболее уязвимые активы</b><span>Приоритет по числу находок и среднему риску</span></div><Network size={15} className="text-slate-600"/></div><div className="divide-y divide-white/[.055]">{vulnerableRows.slice(0,6).map((x:any,i:number)=><Link href={`/assets?q=${encodeURIComponent(x.ip_address)}`} key={x.id} className="flex items-center gap-3 px-4 py-3 hover:bg-white/[.02]"><span className="w-5 font-mono text-[10px] text-slate-700">{String(i+1).padStart(2,'0')}</span><div className="min-w-0 flex-1"><div className="truncate text-[12px] text-slate-300">{x.hostname||x.ip_address}</div><div className="font-mono text-[10px] text-slate-600">{x.ip_address}</div></div><div className="text-right"><b className="font-mono text-[12px] text-slate-300">{x.finding_count}</b><div className="text-[9px] text-slate-600">риск {x.avg_risk}</div></div></Link>)}</div></div>
  </section>
 </div>
}

function Metric({icon,label,value,note,tone='normal',href}:{icon:React.ReactNode;label:string;value:string|number;note:string;tone?:string;href?:string}){const inner=<><div className={`mb-5 flex h-8 w-8 items-center justify-center rounded-md border ${tone==='danger'?'border-rose-500/20 bg-rose-500/[.06] text-rose-400':tone==='accent'?'border-sky-500/20 bg-sky-500/[.06] text-sky-400':'border-white/[.08] bg-white/[.025] text-slate-500'}`}>{icon}</div><div className="text-[10px] font-semibold uppercase tracking-[.14em] text-slate-600">{label}</div><div className={`mt-1 font-mono text-[25px] font-semibold tracking-tight ${tone==='danger'?'text-rose-400':'text-slate-100'}`}>{value}</div><div className="mt-1 text-[10px] text-slate-650">{note}</div></>;return href?<Link href={href} className="metric-card group transition hover:border-sky-500/20">{inner}</Link>:<div className="metric-card">{inner}</div>}
function statusDetail(name:string,v:any){if(name==='redis')return `${v.queue_depth||0} задач в очереди`;if(name==='scan_pipeline')return `${v.pending||0} ожидают · ${v.orphaned_pending||0} потеряно`;if(name==='artifact_storage')return `${v.free_percent||0}% свободно`;if(name==='backup')return v.age_hours==null?'нет данных':`${v.age_hours} ч с последней копии`;return 'Компонент доступен'}
