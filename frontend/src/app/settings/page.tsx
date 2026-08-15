'use client';

import {useState} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {CheckCircle2,Copy,KeyRound,LockKeyhole,ServerCog,ShieldCheck,Trash2} from 'lucide-react';
import {securitySettings} from '@/lib/api';

export default function SettingsPage(){
 const qc=useQueryClient();
 const [tokenName,setTokenName]=useState('automation');
 const [issued,setIssued]=useState('');
 const [mfa,setMfa]=useState<any>(null);
 const [code,setCode]=useState('');
 const [message,setMessage]=useState('');
 const me=useQuery({queryKey:['settings-me'],queryFn:securitySettings.me});
 const engines=useQuery({queryKey:['settings-engines'],queryFn:securitySettings.engines});
 const audit=useQuery({queryKey:['settings-audit'],queryFn:securitySettings.auditIntegrity});
 const tokens=useQuery({queryKey:['settings-tokens'],queryFn:securitySettings.tokens});
 async function createToken(){try{const r=await securitySettings.createToken(tokenName,['read']);setIssued(r.token);await qc.invalidateQueries({queryKey:['settings-tokens']})}catch(e:any){setMessage(e.message)}}
 async function setup(){try{setMfa(await securitySettings.setupMfa())}catch(e:any){setMessage(e.message)}}
 async function enable(){try{await securitySettings.enableMfa(code);setMessage('MFA включена');setMfa(null);await qc.invalidateQueries({queryKey:['settings-me']})}catch(e:any){setMessage(e.message)}}
 return <div className="mx-auto max-w-[1680px] space-y-5">
  <header><div className="eyebrow">Security administration</div><h1>Настройки безопасности</h1><p>Управление MFA, API-доступом, целостностью журнала и движками.</p></header>
  {message&&<div className="rounded-md border border-sky-500/20 bg-sky-500/[.06] p-3 text-xs text-sky-200">{message}</div>}
  <div className="grid gap-4 lg:grid-cols-2">
   <Card icon={LockKeyhole} title="Многофакторная аутентификация"><p className="text-xs text-slate-500">Пользователь: <b className="text-slate-200">{me.data?.user.username}</b> · MFA: <b className={me.data?.user.mfa_enabled?'text-emerald-400':'text-amber-400'}>{me.data?.user.mfa_enabled?'включена':'выключена'}</b></p>{!mfa?<button onClick={setup} className="btn-primary mt-4">Настроить TOTP</button>:<div className="mt-4 space-y-3"><p className="text-xs leading-5 text-slate-500">Добавьте секрет в приложение-аутентификатор. В базе он хранится зашифрованно.</p><code className="block break-all rounded-md bg-black/30 p-3 text-xs text-amber-300">{mfa.secret}</code><div className="flex gap-2"><input value={code} onChange={e=>setCode(e.target.value.replace(/\D/g,''))} maxLength={6} aria-label="Код TOTP" placeholder="123456" className="input font-mono"/><button onClick={enable} className="btn-primary">Подтвердить</button></div></div>}</Card>
   <Card icon={ShieldCheck} title="Целостность Audit Log"><div className="flex items-center gap-3"><CheckCircle2 className={audit.data?.valid?'text-emerald-400':'text-red-400'}/><div><div className="text-sm font-semibold text-slate-100">{audit.data?.valid?'Цепочка валидна':'Нарушение целостности'}</div><div className="text-xs text-slate-600">Записей в защищённой цепочке: {audit.data?.entries??'—'}</div></div></div></Card>
  </div>
  <Card icon={KeyRound} title="Scoped API tokens"><div className="flex gap-2"><input aria-label="Название нового API-токена" value={tokenName} onChange={e=>setTokenName(e.target.value)} className="input flex-1"/><button onClick={createToken} className="btn-primary">Создать read token</button></div>{issued&&<div className="mt-3 rounded-md border border-amber-500/20 bg-amber-500/[.06] p-3"><p className="mb-2 text-xs text-amber-300">Скопируйте сейчас — повторно токен не показывается.</p><div className="flex gap-2"><code className="min-w-0 flex-1 break-all text-xs text-white">{issued}</code><button aria-label="Копировать токен" onClick={()=>navigator.clipboard.writeText(issued)}><Copy size={16}/></button></div></div>}<div className="mt-4 space-y-2">{(tokens.data||[]).map((t:any)=><div key={t.id} className={`flex items-center rounded-md border border-white/[.07] px-3 py-2 text-xs ${t.revoked?'opacity-50':''}`}><span className="text-slate-200">{t.name}</span><code className="ml-3 text-slate-600">{t.prefix}…</code><span className="ml-auto text-slate-600">{t.revoked?'отозван':t.scopes.join(', ')}</span>{!t.revoked&&<button aria-label={`Отозвать токен ${t.name}`} onClick={async()=>{await securitySettings.revokeToken(t.id);qc.invalidateQueries({queryKey:['settings-tokens']})}} className="ml-3 text-red-400"><Trash2 size={15}/></button>}</div>)}</div></Card>
  <Card icon={ServerCog} title="Движки сканирования"><div className="grid gap-2 md:grid-cols-2">{(engines.data||[]).map((e:any)=><div key={e.name} className="rounded-md border border-white/[.07] p-3"><div className="flex justify-between text-xs"><b className="text-slate-200">{e.name}</b><span className={e.available?'text-emerald-400':'text-red-400'}>{e.available?'готов':'недоступен'}</span></div><div className="mt-1 truncate font-mono text-[10px] text-slate-600" title={e.version}>{e.version}</div></div>)}</div></Card>
 </div>;
}

function Card({icon:Icon,title,children}:{icon:any,title:string,children:any}){return <section className="panel p-5"><h2 className="mb-4 flex items-center gap-2 text-[13px] font-semibold text-white"><Icon size={17} className="text-sky-400"/>{title}</h2>{children}</section>}
