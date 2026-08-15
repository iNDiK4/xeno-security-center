'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Network,
  Server,
  ShieldAlert,
  Radar,
  Activity,
  FileText,
  Settings,
  ShieldCheck,
  ChevronRight,
  KeyRound,
  CalendarClock,
  Globe2,
  Wrench,
  BookOpenCheck,
  History,
  BellRing,
  ClipboardCheck,
  RadioTower,
  Tags,
} from 'lucide-react';

const NAV_ITEMS = [
  { href: '/intelligence', label: 'Vulnerability Intelligence', icon: BookOpenCheck },
  { href: '/remediation', label: 'Устранение и SLA', icon: Wrench },
  { href: '/risk-exceptions', label: 'Исключения риска', icon: ClipboardCheck },
  { href: '/network', label: 'Карта сети', icon: Network },
  { href: '/assets', label: 'Активы', icon: Server },
  { href: '/asset-governance', label: 'Группы и идентичность', icon: Tags },
  { href: '/exposure-changes', label: 'Изменения поверхности', icon: History },
  { href: '/findings', label: 'Уязвимости', icon: ShieldAlert },
  { href: '/scans', label: 'Сканирование', icon: Radar },
  { href: '/access', label: 'Доверенный доступ', icon: KeyRound },
  { href: '/collectors', label: 'Коллекторы площадок', icon: RadioTower },
  { href: '/external', label: 'Внешний контур', icon: Globe2 },
  { href: '/schedules', label: 'Расписания', icon: CalendarClock },
  { href: '/notifications', label: 'Уведомления', icon: BellRing },
  { href: '/monitoring', label: 'Мониторинг', icon: Activity },
  { href: '/reports', label: 'Отчёты', icon: FileText },
  { href: '/settings', label: 'Настройки', icon: Settings },
];

export default function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="w-60 shrink-0 border-r border-[#1f2937] bg-[#0d1220] flex flex-col overflow-y-auto">
      <div className="px-4 pt-4 pb-3">
        <p className="text-[10px] font-semibold uppercase tracking-widest text-[#6b7280]">Навигация</p>
      </div>
      <nav className="flex-1 px-2 space-y-0.5">
        {NAV_ITEMS.map((item) => {
          const active = pathname === item.href || (item.href !== '/network' && pathname.startsWith(item.href));
          const Icon = item.icon;
          return (
            <Link
              key={item.href}
              href={item.href}
              className={`group flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors ${
                active
                  ? 'bg-blue-500/10 text-blue-400 border-l-2 border-blue-500'
                  : 'text-[#9ca3af] border-l-2 border-transparent hover:bg-[#111827] hover:text-slate-200'
              }`}
            >
              <Icon size={16} className={active ? 'text-blue-400' : 'text-[#6b7280] group-hover:text-slate-300'} />
              <span className="flex-1">{item.label}</span>
              {active && <ChevronRight size={14} className="text-blue-400" />}
            </Link>
          );
        })}
      </nav>
      <div className="p-3 border-t border-[#1f2937] space-y-3">
        <div className="rounded-md border border-[#1f2937] bg-[#111827] p-3">
          <div className="flex items-center gap-2">
            <ShieldCheck size={14} className="text-[#22c55e]" />
            <span className="text-xs font-medium text-slate-200">Сканер-агент</span>
          </div>
          <div className="mt-1.5 flex items-center gap-1.5 text-[11px] text-[#6b7280]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#22c55e] animate-pulse" />
            готов к заданиям
          </div>
        </div>
        <p className="text-[10px] text-[#4b5563] px-1">
          XENO Security 1.3<br />защищённый контур управления
        </p>
      </div>
    </aside>
  );
}
