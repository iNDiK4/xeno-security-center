"use client";

import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, Plus, Trash2 } from "lucide-react";
import { api } from "@/lib/api";

export default function SchedulesPage() {
  const client = useQueryClient();
  const schedules = useQuery({ queryKey: ["schedules"], queryFn: api.getSchedules });
  const [form, setForm] = useState({ name: "Обнаружение локальной сети", target: "192.168.3.0/24", scan_type: "discovery", interval_minutes: 360, enabled: true });
  const refresh = () => client.invalidateQueries({ queryKey: ["schedules"] });
  const create = useMutation({ mutationFn: api.createSchedule, onSuccess: refresh });
  const remove = useMutation({ mutationFn: api.deleteSchedule, onSuccess: refresh });
  const submit = (event: FormEvent) => { event.preventDefault(); create.mutate(form); };

  return <div className="space-y-6">
    <header><div className="eyebrow">Автоматизация контроля</div><h1>Расписания сканирования</h1><p>Периодические проверки сети с защищённой очередью и повторным запуском.</p></header>
    <div className="grid grid-cols-1 xl:grid-cols-[1fr_1.6fr] gap-6">
      <form className="panel p-6 space-y-4" onSubmit={submit}>
        <div className="flex gap-3 items-center"><CalendarClock className="text-cyan-400"/><b>Новое расписание</b></div>
        <label className="block text-sm text-slate-400">Название<input className="input mt-2 w-full" value={form.name} onChange={e=>setForm({...form,name:e.target.value})}/></label>
        <label className="block text-sm text-slate-400">Цель<input className="input mt-2 w-full font-mono" value={form.target} onChange={e=>setForm({...form,target:e.target.value})}/></label>
        <div className="grid grid-cols-2 gap-3">
          <label className="text-sm text-slate-400">Тип<select className="input mt-2 w-full" value={form.scan_type} onChange={e=>setForm({...form,scan_type:e.target.value})}><option value="discovery">Обнаружение</option><option value="fingerprint">Паспортизация</option><option value="host_scan">Проверка хоста</option><option value="full">Полная проверка</option></select></label>
          <label className="text-sm text-slate-400">Интервал, минут<input type="number" min="15" className="input mt-2 w-full" value={form.interval_minutes} onChange={e=>setForm({...form,interval_minutes:Number(e.target.value)})}/></label>
        </div>
        <button className="btn-primary w-full flex justify-center gap-2" disabled={create.isPending}><Plus size={17}/>{create.isPending ? "Создание…" : "Создать расписание"}</button>
      </form>
      <section className="panel">
        <div className="panel-title"><div><b>Активные задания</b><span>Следующий запуск рассчитывается сервером</span></div></div>
        {schedules.isLoading ? <p className="p-6 text-slate-500">Загрузка…</p> : (schedules.data || []).length === 0 ? <p className="p-8 text-center text-slate-500">Расписаний пока нет</p> : (schedules.data || []).map((item:any)=><div className="grid grid-cols-[1.4fr_1fr_100px_42px] table-row items-center" key={item.id}><div><b>{item.name}</b><div className="text-xs text-slate-500 font-mono mt-1">{item.target} · {item.scan_type}</div></div><div className="text-xs text-slate-400">Следующий запуск<br/><span className="text-slate-200">{new Date(item.next_run_at).toLocaleString("ru-RU")}</span></div><span className={`status ${item.enabled ? "ok" : "warn"}`}>{item.enabled ? "Активно" : "Пауза"}</span><button aria-label="Удалить" onClick={()=>remove.mutate(item.id)} className="text-slate-500 hover:text-red-400"><Trash2 size={17}/></button></div>)}
      </section>
    </div>
  </div>;
}
