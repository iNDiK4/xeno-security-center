"use client";
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fingerprint, KeyRound, Server, ShieldCheck, Trash2, Wifi } from "lucide-react";
import { api } from "@/lib/api";

const field="mt-2 w-full rounded-lg border border-[#273449] bg-[#0b1220] p-2.5";
export default function AccessPage(){
  const qc=useQueryClient();
  const assets=useQuery({queryKey:["assets-access"],queryFn:()=>api.assets.list({page:1,limit:100})});
  const credentials=useQuery({queryKey:["credentials"],queryFn:api.getCredentials});
  const candidates=useMemo(()=>((assets.data?.items||[]).filter((a:any)=>a.credential_status==="requested"||a.device_type==="server")),[assets.data]);
  const [form,setForm]=useState({asset_id:"",name:"Администратор сервера",kind:"ssh_key",username:"",secret:"",expected_host_key:""});
  const [fingerprint,setFingerprint]=useState("");
  const hostKey=useMutation({mutationFn:api.getSshHostKey,onSuccess:(data:any)=>{setFingerprint(data.fingerprint);setForm(v=>({...v,expected_host_key:data.public_key}))}});
  const add=useMutation({mutationFn:api.createCredential,onSuccess:()=>{setForm(v=>({...v,secret:""}));qc.invalidateQueries({queryKey:["credentials"]});qc.invalidateQueries({queryKey:["assets-access"]})}});
  const test=useMutation({mutationFn:api.testCredential});
  const remove=useMutation({mutationFn:api.deleteCredential,onSuccess:()=>qc.invalidateQueries({queryKey:["credentials"]})});
  const ssh=form.kind.startsWith("ssh_");
  return <div className="space-y-5">
    <header><div className="text-[10px] uppercase tracking-[.2em] text-blue-400">Credentialed inventory</div><h1 className="text-xl font-bold mt-1">Доверенный доступ</h1><p className="text-sm text-slate-500 mt-1">Секреты шифруются. Подбор паролей не выполняется. Для SSH обязательно подтверждение отпечатка сервера.</p></header>
    <div className="grid grid-cols-1 xl:grid-cols-[1fr_1.4fr] gap-5">
      <form className="rounded-xl border border-[#1f2937] bg-[#0f172a] p-5 space-y-4" onSubmit={e=>{e.preventDefault();add.mutate(form)}}>
        <div className="flex gap-2 items-center"><KeyRound size={18} className="text-blue-400"/><b>Добавить доступ</b></div>
        <label className="block text-xs text-slate-400">Актив<select className={field} value={form.asset_id} onChange={e=>{setFingerprint("");setForm({...form,asset_id:e.target.value,expected_host_key:""})}} required><option value="">Выберите устройство</option>{(assets.data?.items||[]).map((a:any)=><option value={a.id} key={a.id}>{a.hostname||a.ip_address} · {a.ip_address}</option>)}</select></label>
        <label className="block text-xs text-slate-400">Способ<select className={field} value={form.kind} onChange={e=>setForm({...form,kind:e.target.value})}><option value="ssh_key">SSH · приватный ключ</option><option value="ssh_password">SSH · пароль</option><option value="winrm_password">WinRM · NTLM</option><option value="snmp_v2">SNMP v2 · community</option></select></label>
        {ssh&&<div className="rounded-lg border border-[#273449] p-3"><button type="button" disabled={!form.asset_id||hostKey.isPending} onClick={()=>hostKey.mutate(form.asset_id)} className="text-xs text-cyan-300"><Fingerprint size={15} className="inline mr-2"/>Получить ключ сервера</button>{fingerprint&&<div className="mt-2 text-xs"><div className="text-amber-300 font-mono break-all">{fingerprint}</div><p className="text-slate-500 mt-1">Сверьте отпечаток с администратором сервера. Сохранение означает подтверждение.</p></div>}{hostKey.error&&<p className="text-red-400 text-xs mt-2">{(hostKey.error as Error).message}</p>}</div>}
        <label className="block text-xs text-slate-400">Логин<input className={field} value={form.username} onChange={e=>setForm({...form,username:e.target.value})}/></label>
        <label className="block text-xs text-slate-400">Секрет<textarea className={`${field} min-h-24 font-mono`} value={form.secret} onChange={e=>setForm({...form,secret:e.target.value})} required autoComplete="new-password"/></label>
        <button className="w-full rounded-lg bg-blue-600 hover:bg-blue-500 p-2.5 text-sm font-medium" disabled={add.isPending||(ssh&&!form.expected_host_key)}>{add.isPending?"Шифрование…":"Сохранить защищённо"}</button>{add.error&&<p className="text-xs text-red-400">{(add.error as Error).message}</p>}
      </form>
      <div className="space-y-5">
        <section className="rounded-xl border border-[#1f2937] bg-[#0f172a]"><div className="p-4 border-b border-[#1f2937] flex justify-between"><b>Запрашивают доступ</b><span className="text-xs text-amber-400">{candidates.length}</span></div>{candidates.length===0?<p className="p-5 text-sm text-slate-500">Управляемые интерфейсы пока не обнаружены.</p>:candidates.map((a:any)=><div key={a.id} className="p-4 border-b border-[#1f2937] flex items-center gap-3"><Server size={17} className="text-amber-400"/><div><b className="text-sm">{a.hostname||a.ip_address}</b><p className="text-xs text-slate-500 font-mono">{a.ip_address} · {a.os_guess||"ОС уточняется"}</p></div><span className="ml-auto text-xs text-amber-300">нужен доступ</span></div>)}</section>
        <section className="rounded-xl border border-[#1f2937] bg-[#0f172a]"><div className="p-4 border-b border-[#1f2937]"><b>Хранилище учётных данных</b></div>{(credentials.data||[]).map((c:any)=><div key={c.id} className="p-4 border-b border-[#1f2937] flex items-center gap-3"><ShieldCheck size={17} className={c.last_test_status==="success"?"text-green-400":"text-slate-500"}/><div><b className="text-sm">{c.name}</b><p className="text-xs text-slate-500">{c.kind} · {c.username||"без логина"} · секрет скрыт</p></div><button onClick={()=>test.mutate(c.id)} className="ml-auto text-xs rounded border border-[#334155] px-3 py-1.5 hover:border-blue-500"><Wifi size={13} className="inline mr-1"/>Проверить</button><button aria-label="Удалить" onClick={()=>remove.mutate(c.id)} className="text-slate-600 hover:text-red-400"><Trash2 size={16}/></button></div>)}{(credentials.data||[]).length===0&&<p className="p-5 text-sm text-slate-500">Секретов пока нет.</p>}</section>
        {test.data&&<div className={`rounded-lg border p-3 text-sm ${test.data.success?"border-green-800 text-green-300":"border-red-800 text-red-300"}`}>{test.data.success?"Подключение подтверждено":"Подключиться не удалось"}: {test.data.detail}</div>}
      </div>
    </div>
  </div>;
}
