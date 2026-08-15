'use client';
import {usePathname,useRouter} from 'next/navigation';
import {useEffect,useRef,useState} from 'react';
import {Bell,Command,Menu,Search} from 'lucide-react';
import {useQuery} from '@tanstack/react-query';
import {securitySettings} from '@/lib/api';

const TITLES:Record<string,string>={monitoring:'Центр управления',network:'Карта инфраструктуры',assets:'Активы','asset-governance':'Управление активами',external:'Внешний контур','exposure-changes':'История поверхности',findings:'Уязвимости',intelligence:'Vulnerability Intelligence',remediation:'Устранение и SLA','risk-exceptions':'Исключения риска',scans:'Сканирования',schedules:'Расписания',collectors:'Коллекторы',notifications:'Уведомления',reports:'Отчёты',access:'Доверенный доступ',settings:'Настройки'};

export default function TopBar({onMenu}:{onMenu?:()=>void}){
 const router=useRouter(),pathname=usePathname(),[query,setQuery]=useState('');
 const searchRef=useRef<HTMLInputElement>(null);
 const {data:health}=useQuery({queryKey:['shell-health'],queryFn:securitySettings.systemHealth,refetchInterval:30000,retry:1});
 const {data:identity}=useQuery({queryKey:['shell-identity'],queryFn:securitySettings.me,staleTime:300000});
 const section=pathname.split('/')[1]||'monitoring',title=TITLES[section]||'XENO Security Center';
 function submit(e:React.FormEvent){e.preventDefault();const q=query.trim();if(!q)return;router.push(/^CVE-/i.test(q)?`/findings?q=${encodeURIComponent(q.toUpperCase())}`:`/assets?q=${encodeURIComponent(q)}`)}
 useEffect(()=>{const handler=(event:KeyboardEvent)=>{if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'){event.preventDefault();searchRef.current?.focus()}};window.addEventListener('keydown',handler);return()=>window.removeEventListener('keydown',handler)},[]);
 const initials=(identity?.user.username||'User').split(/[._\-\s]+/).filter(Boolean).slice(0,2).map(x=>x[0]?.toUpperCase()).join('')||'U';
 const state=health?.status||'checking';
 return <header className="app-topbar">
   <button onClick={onMenu} aria-label="Открыть меню" className="icon-button lg:hidden"><Menu size={18}/></button>
   <div className="min-w-0"><div className="truncate text-sm font-semibold text-slate-100">{title}</div><div className="hidden text-[10px] text-slate-600 sm:block">Локальный защищённый контур</div></div>
   <form onSubmit={submit} role="search" className="relative mx-auto hidden w-full max-w-lg md:block"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-600"/><input ref={searchRef} aria-label="Глобальный поиск" value={query} onChange={e=>setQuery(e.target.value)} className="command-search" placeholder="IP, hostname, CVE или актив…"/><span aria-hidden="true" className="absolute right-2.5 top-1/2 flex -translate-y-1/2 items-center gap-1 rounded border border-white/[.08] bg-white/[.03] px-1.5 py-0.5 text-[9px] text-slate-600"><Command size={9}/>K</span></form>
   <div className="ml-auto flex items-center gap-2">
     <div className={`health-pill ${state}`}><span className={`status-dot ${state==='ok'?'status-dot-ok':state==='degraded'?'status-dot-warn':'status-dot-error'}`}/><span className="hidden sm:inline">{state==='ok'?'Все системы работают':state==='degraded'?'Есть предупреждения':state==='checking'?'Проверка…':'Требуется внимание'}</span><span className="sm:hidden">{state==='ok'?'OK':'!'}</span></div>
     <button onClick={()=>router.push('/notifications')} aria-label="Уведомления" className="icon-button"><Bell size={16}/></button>
     <div className="user-avatar" title={`${identity?.user.username||'Пользователь'} · ${identity?.user.role||''}`}>{initials}</div>
   </div>
 </header>
}
