'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Activity, BellRing, BookOpenCheck, CalendarClock, ClipboardCheck, FileText,
  Globe2, History, KeyRound, LayoutDashboard, Network, Radar, RadioTower,
  Server, Settings, ShieldAlert, ShieldCheck, SquareTerminal, Tags, Wrench, X,
} from 'lucide-react';

const GROUPS = [
  { label: 'Обзор', items: [
    { href: '/monitoring', label: 'Центр управления', icon: LayoutDashboard },
    { href: '/network', label: 'Карта инфраструктуры', icon: Network },
  ]},
  { label: 'Поверхность атаки', items: [
    { href: '/assets', label: 'Активы', icon: Server },
    { href: '/asset-governance', label: 'Группы и идентичность', icon: Tags },
    { href: '/external', label: 'Внешний контур', icon: Globe2 },
    { href: '/exposure-changes', label: 'История изменений', icon: History },
  ]},
  { label: 'Уязвимости', items: [
    { href: '/findings', label: 'Находки', icon: ShieldAlert },
    { href: '/intelligence', label: 'База уязвимостей', icon: BookOpenCheck },
    { href: '/remediation', label: 'Устранение и SLA', icon: Wrench },
    { href: '/risk-exceptions', label: 'Исключения риска', icon: ClipboardCheck },
  ]},
  { label: 'Операции', items: [
    { href: '/scans', label: 'Сканирования', icon: Radar },
    { href: '/tools', label: 'Инструменты', icon: SquareTerminal },
    { href: '/schedules', label: 'Расписания', icon: CalendarClock },
    { href: '/collectors', label: 'Коллекторы', icon: RadioTower },
    { href: '/notifications', label: 'Уведомления', icon: BellRing },
    { href: '/reports', label: 'Отчёты', icon: FileText },
  ]},
  { label: 'Управление', items: [
    { href: '/access', label: 'Доверенный доступ', icon: KeyRound },
    { href: '/settings', label: 'Настройки', icon: Settings },
  ]},
];

export default function Sidebar({open=false,onClose}:{open?:boolean;onClose?:()=>void}) {
  const pathname = usePathname();
  return <>
    {open && <button aria-label="Закрыть меню" onClick={onClose} className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"/>}
    <aside className={`app-sidebar ${open?'translate-x-0':'-translate-x-full'} lg:translate-x-0`}>
      <div className="flex h-16 items-center gap-3 border-b border-white/[.07] px-4">
        <div className="brand-mark"><ShieldCheck size={19}/></div>
        <div className="min-w-0"><div className="text-[13px] font-bold tracking-[.08em] text-white">XENO</div><div className="text-[9px] font-medium uppercase tracking-[.18em] text-slate-500">Security Center</div></div>
        <button aria-label="Закрыть" onClick={onClose} className="ml-auto text-slate-500 hover:text-white lg:hidden"><X size={18}/></button>
      </div>
      <nav className="flex-1 overflow-y-auto px-2.5 py-4">
        {GROUPS.map(group=><section key={group.label} className="mb-5">
          <h2 className="mb-1.5 px-2.5 text-[9px] font-semibold uppercase tracking-[.2em] text-slate-600">{group.label}</h2>
          <div className="space-y-0.5">{group.items.map(item=>{
            const active=pathname===item.href||pathname.startsWith(`${item.href}/`);const Icon=item.icon;
            return <Link onClick={onClose} key={item.href} href={item.href} className={`nav-item ${active?'active':''}`}><Icon size={15}/><span>{item.label}</span>{active&&<span className="ml-auto h-1.5 w-1.5 rounded-full bg-sky-400"/>}</Link>
          })}</div>
        </section>)}
      </nav>
      <div className="border-t border-white/[.07] p-3">
        <div className="rounded-md border border-emerald-500/15 bg-emerald-500/[.04] px-3 py-2.5">
          <div className="flex items-center gap-2 text-[11px] font-medium text-slate-300"><Activity size={13} className="text-emerald-400"/>Контур активен</div>
          <div className="mt-1.5 flex items-center gap-2 text-[10px] text-slate-600"><span className="status-dot status-dot-ok"/>Сервисы под наблюдением</div>
        </div>
        <div className="mt-3 flex justify-between px-1 font-mono text-[9px] text-slate-700"><span>SELF-HOSTED</span><span>v1.4</span></div>
      </div>
    </aside>
  </>;
}
