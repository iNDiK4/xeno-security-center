const API_BASE = '/api';

interface FetchOptions {
  method?: string;
  body?: unknown;
}

export interface HealthCheck { status: string; age_hours?: number; detail?: string; }
export interface SystemHealth { status: string; checked_at: string; checks: Record<string, HealthCheck>; }
export interface RemediationProject { id: string; name: string; description?: string; owner: string; status: string; due_at: string; overdue: boolean; progress: number; findings_fixed: number; findings_total: number; }
export interface RiskExceptionRecord { id: string; finding_id: string; finding_title?: string; reason: string; status: string; requester: string; reviewer?: string; review_note?: string; expires_at: string; requested_at: string; }
export interface CollectorRecord { id: string; name: string; version: string; capabilities: string[]; last_seen_at?: string; active: boolean; }
export interface CollectorEnrollmentResponse { enrollment_token: string; expires_at: string; }
export interface AssetRule { field: string; op: string; value: string|number|boolean|string[]; }
export interface AssetRules { all: AssetRule[]; }
export interface AssetGroupRecord { id: string; name: string; description?: string; group_type: 'static'|'dynamic'; rules?: AssetRules; asset_count: number; }
export interface SavedAssetQueryRecord { id: string; name: string; owner: string; filters: AssetRules; shared: boolean; }
export interface MergeSuggestionRecord { id: string; source_asset_id: string; target_asset_id: string; confidence: number; reasons: string[]; status: string; created_at: string; }

async function fetchApi<T>(path: string, options?: FetchOptions): Promise<T> {
  const csrf = typeof document === 'undefined' ? '' : document.cookie.split('; ').find(v => v.startsWith('xeno_csrf='))?.split('=')[1] || '';
  const res = await fetch(`${API_BASE}${path}`, {
    method: options?.method || 'GET',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(csrf ? { 'X-CSRF-Token': decodeURIComponent(csrf) } : {}) },
    body: options?.body ? JSON.stringify(options.body) : undefined,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || `Ошибка ${res.status}`);
  }
  return res.json();
}

export const auth = {
  me: () => fetchApi<{ user: { username: string; role: string; mfa_enabled: boolean } }>('/auth/me'),
  login: (username: string, password: string, otp?: string) => fetchApi<any>('/auth/login', { method: 'POST', body: { username, password, otp: otp || undefined } }),
  logout: () => fetchApi('/auth/logout', { method: 'POST' }),
};

async function uploadBdu(file: File) {
  const csrf = document.cookie.split('; ').find(v => v.startsWith('xeno_csrf='))?.split('=')[1] || '';
  const form = new FormData(); form.append('file', file);
  const res = await fetch('/api/intelligence/bdu/import', { method:'POST', credentials:'same-origin', headers:{'X-CSRF-Token':decodeURIComponent(csrf)}, body:form });
  if (!res.ok) { const err=await res.json().catch(()=>({detail:res.statusText})); throw new Error(err.detail); }
  return res.json();
}

export const intelligence = {
  list: (search='') => fetchApi<any>(`/intelligence?search=${encodeURIComponent(search)}&page_size=100`),
  status: () => fetchApi<any>('/intelligence/status'),
  refresh: () => fetchApi<any>('/intelligence/refresh?limit=100', { method:'POST' }),
  uploadBdu,
};

export const securitySettings = {
  me: auth.me,
  engines: () => fetchApi<any[]>('/system/engines'),
  auditIntegrity: () => fetchApi<any>('/audit/integrity'),
  systemHealth: () => fetchApi<SystemHealth>('/system/health'),
  tokens: () => fetchApi<any[]>('/tokens'),
  createToken: (name:string, scopes:string[]) => fetchApi<any>('/tokens',{method:'POST',body:{name,scopes,expires_days:90}}),
  revokeToken: (id:string) => fetchApi<any>(`/tokens/${id}`,{method:'DELETE'}),
  setupMfa: () => fetchApi<any>('/users/me/mfa/setup',{method:'POST'}),
  enableMfa: (code:string) => fetchApi<any>('/users/me/mfa/enable',{method:'POST',body:{code}}),
};

// ── Dashboard ──
export const dashboard = {
  getSummary: () => fetchApi<{ total_assets: number; total_findings: number; average_risk_score: number; risk_distribution: Record<string, number>; recent_scans: any[] }>('/dashboard/summary'),
  getRiskTrend: () => fetchApi<any[]>('/dashboard/risk-trend'),
  getTopVulnerable: () => fetchApi<any[]>('/dashboard/top-vulnerable'),
};

// ── Scans ──
export const scans = {
  list: (params?: { page?: number; limit?: number; status?: string }) => {
    const qs=new URLSearchParams();
    if(params?.page)qs.set('page',String(params.page));
    if(params?.limit)qs.set('page_size',String(params.limit));
    if(params?.status)qs.set('status',params.status);
    return fetchApi<any>(`/scans${qs.toString()?`?${qs}`:''}`);
  },
  get: (id: string) => fetchApi<any>(`/scans/${id}`),
  execution: (id:string) => fetchApi<any>(`/scans/${id}/execution`),
  policies: () => fetchApi<any[]>('/scans/policies/catalog'),
  create: (data: { target: string; scan_type: string; config?: any; policy_id?:string }) =>
    fetchApi<any>('/scans', { method: 'POST', body: data }),
  cancel: (id: string) => fetchApi(`/scans/${id}/cancel`, { method: 'POST' }),
  delete: (id: string) => fetchApi(`/scans/${id}`, { method: 'DELETE' }),
};

// ── Findings ──
export const findings = {
  list: (params?: { scan_id?: string; severity?: string; asset_id?: string; scanner_engine?: string; page?: number; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.scan_id) qs.set('scan_id', params.scan_id);
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.asset_id) qs.set('asset_id', params.asset_id);
    if (params?.scanner_engine) qs.set('scanner_engine', params.scanner_engine);
    if (params?.page) qs.set('page', String(params.page));
    if (params?.limit) qs.set('page_size', String(params.limit));
    return fetchApi<any>(`/findings${qs.toString() ? '?' + qs.toString() : ''}`);
  },
  get: (id: string) => fetchApi<any>(`/findings/${id}`),
  explain: (id: string) => fetchApi<any>(`/findings/${id}/explain`, { method: 'POST' }),
  explainBatch: (ids: string[]) => fetchApi<any>('/findings/explain-batch', { method: 'POST', body: { finding_ids: ids } }),
  stats: () => fetchApi<any>('/findings/stats'),
  workflowSummary: () => fetchApi<any>('/findings/workflow/summary'),
  update: (id: string, data: any) => fetchApi<any>(`/findings/${id}`, { method: 'PATCH', body: data }),
  history: (id: string) => fetchApi<any>(`/findings/${id}/history`),
  comment: (id: string, body: string) => fetchApi<any>(`/findings/${id}/comments`, { method: 'POST', body: { body } }),
  revalidate: (id: string) => fetchApi<any>(`/findings/${id}/revalidate`, { method: 'POST' }),
};

// ── Assets ──
export const assets = {
  list: (params?: { search?: string; page?: number; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set('search', params.search);
    if (params?.page) qs.set('page', String(params.page));
    if (params?.limit) qs.set('page_size', String(params.limit));
    return fetchApi<any>(`/assets${qs.toString() ? '?' + qs.toString() : ''}`);
  },
  get: (id: string) => fetchApi<any>(`/assets/${id}`),
  inventory: (id: string) => fetchApi<any>(`/assets/${id}/inventory`),
  sites: () => fetchApi<any[]>('/assets/taxonomy/sites'),
  zones: () => fetchApi<any[]>('/assets/taxonomy/zones'),
  tags: () => fetchApi<any[]>('/assets/taxonomy/tags'),
  groups: () => fetchApi<AssetGroupRecord[]>('/assets/groups'),
  createGroup: (data:{name:string;description?:string;group_type:'static'|'dynamic';rules?:AssetRules}) => fetchApi<{id:string}>('/assets/groups',{method:'POST',body:data}),
  deleteGroup: (id:string) => fetchApi<void>(`/assets/groups/${id}`,{method:'DELETE'}),
  groupAssets: (id:string) => fetchApi<any[]>(`/assets/groups/${id}/assets`),
  savedQueries: () => fetchApi<SavedAssetQueryRecord[]>('/assets/saved-queries'),
  createSavedQuery: (data:{name:string;filters:AssetRules;shared:boolean}) => fetchApi<{id:string}>('/assets/saved-queries',{method:'POST',body:data}),
  deleteSavedQuery: (id:string) => fetchApi<void>(`/assets/saved-queries/${id}`,{method:'DELETE'}),
  mergeSuggestions: () => fetchApi<MergeSuggestionRecord[]>('/assets/merge-suggestions'),
  merge: (source_asset_id:string,target_asset_id:string) => fetchApi<{merged:boolean;canonical_asset_id:string;historical_asset_id:string}>('/assets/merge',{method:'POST',body:{source_asset_id,target_asset_id}}),
  dismissMerge: (id:string) => fetchApi<{dismissed:boolean}>(`/assets/merge-suggestions/${id}/dismiss`,{method:'POST'}),
  restore: (id:string) => fetchApi<{restored:boolean}>(`/assets/${id}/restore`,{method:'POST'}),
  updateContext: (id:string,data:any) => fetchApi<any>(`/assets/${id}/context`,{method:'PATCH',body:data}),
  delete: (id: string) => fetchApi(`/assets/${id}`, { method: 'DELETE' }),
};

export const exposureChanges = {
  list: (days=30,severity='',since='',until='') => fetchApi<any>(`/exposure-changes?days=${days}${severity?`&severity=${severity}`:''}${since?`&since=${encodeURIComponent(since)}`:''}${until?`&until=${encodeURIComponent(until)}`:''}&page_size=200`),
  summary: (days=30,since='',until='') => fetchApi<any>(`/exposure-changes/summary?days=${days}${since?`&since=${encodeURIComponent(since)}`:''}${until?`&until=${encodeURIComponent(until)}`:''}`),
};
export const setup = {
  status: () => fetchApi<any>('/setup/status'),
  initialize: (data:any) => fetchApi<any>('/setup/initialize',{method:'POST',body:data}),
};

export const notifications = {
  overview: () => fetchApi<any>('/notifications/overview'),
  channels: () => fetchApi<any[]>('/notifications/channels'),
  createChannel: (data:any) => fetchApi<any>('/notifications/channels',{method:'POST',body:data}),
  deleteChannel: (id:string) => fetchApi<any>(`/notifications/channels/${id}`,{method:'DELETE'}),
  testChannel: (id:string) => fetchApi<any>(`/notifications/channels/${id}/test`,{method:'POST'}),
  rules: () => fetchApi<any[]>('/notifications/rules'),
  createRule: (data:any) => fetchApi<any>('/notifications/rules',{method:'POST',body:data}),
  deleteRule: (id:string) => fetchApi<any>(`/notifications/rules/${id}`,{method:'DELETE'}),
  deliveries: (status='') => fetchApi<any[]>(`/notifications/deliveries${status?`?status=${status}`:''}`),
  retry: (id:string) => fetchApi<any>(`/notifications/deliveries/${id}/retry`,{method:'POST'}),
};
export const remediation = {
  projects: () => fetchApi<RemediationProject[]>('/remediation/projects'),
  project: (id:string) => fetchApi<RemediationProject>(`/remediation/projects/${id}`),
  createProject: (data:unknown) => fetchApi<RemediationProject>('/remediation/projects',{method:'POST',body:data}),
  updateProject: (id:string,data:unknown) => fetchApi<RemediationProject>(`/remediation/projects/${id}`,{method:'PATCH',body:data}),
  addFindings: (id:string,finding_ids:string[]) => fetchApi<RemediationProject>(`/remediation/projects/${id}/findings`,{method:'POST',body:{finding_ids}}),
};

export const riskExceptions = {
  list: (status='') => fetchApi<RiskExceptionRecord[]>(`/risk-exceptions${status?`?status=${status}`:''}`),
  create: (data:{finding_id:string;reason:string;expires_at:string}) => fetchApi<RiskExceptionRecord>('/risk-exceptions',{method:'POST',body:data}),
  review: (id:string,decision:'approved'|'rejected',note:string) => fetchApi<RiskExceptionRecord>(`/risk-exceptions/${id}/review`,{method:'POST',body:{decision,note}}),
  cancel: (id:string) => fetchApi<RiskExceptionRecord>(`/risk-exceptions/${id}/cancel`,{method:'POST'}),
};

export const collectors = {
  list: () => fetchApi<CollectorRecord[]>('/collectors'),
  createEnrollment: (name:string,site_id?:string) => fetchApi<CollectorEnrollmentResponse>('/collectors/enrollments',{method:'POST',body:{name,site_id:site_id||undefined,ttl_minutes:30}}),
  revoke: (id:string) => fetchApi<{revoked:boolean}>(`/collectors/${id}/revoke`,{method:'POST'}),
};

// ── AI ──
export const ai = {
  explain: (findingData: any) => fetchApi<any>('/ai/explain', { method: 'POST', body: findingData }),
  models: () => fetchApi<string[]>('/ai/models'),
  configure: (config: { api_base_url?: string; api_key?: string; model?: string }) =>
    fetchApi('/ai/configure', { method: 'POST', body: config }),
};

// Convenience re-export
// Backwards-compatible wrappers for pages that call api.listAssets(page, pageSize, search) etc.
export const listAssets = (page: number, pageSize: number, search?: string) =>
  assets.list({ page, limit: pageSize, search });

export const listFindings = (
  page: number,
  pageSize: number,
  scanId?: string,
  severity?: string,
  assetId?: string,
  scannerEngine?: string
) =>
  findings.list({ page, limit: pageSize, scan_id: scanId, severity, asset_id: assetId, scanner_engine: scannerEngine });

export const listScans = (page: number, pageSize: number, status?: string) =>
  scans.list({ page, limit: pageSize });

export const getFinding = (id: string) => findings.get(id);
export const getScan = (id: string) => scans.get(id);
export const getAsset = (id: string) => assets.get(id);
export const createScan = (data: { target: string; scan_type: string; config?: any }) => scans.create(data);
export const explainFinding = (id: string) => findings.explain(id);
export const getDashboardSummary = () => dashboard.getSummary();
export const getRiskTrend = () => dashboard.getRiskTrend();
export const getTopVulnerable = () => dashboard.getTopVulnerable();
export const configureAI = (api_base_url?: string, api_key?: string, model?: string) => ai.configure({ api_base_url, api_key, model });
export const getAIModels = () => ai.models();

export const quickPortScan = (target: string) => fetchApi(`/tools/port-scan`, { method: 'POST', body: { target } });
export const lookupCVE = (cve_id: string) => fetchApi(`/tools/cve/${cve_id}`);
export const checkSSL = (domain: string) => fetchApi(`/tools/ssl-check`, { method: 'POST', body: { domain } });
export const dnsLookup = (domain: string) => fetchApi(`/tools/dns`, { method: 'POST', body: { domain } });
export const findSubdomains = (domain: string) => fetchApi(`/tools/subdomains`, { method: 'POST', body: { domain } });
export const getCredentials = () => fetchApi<any[]>('/credentials');
export const createCredential = (data:any) => fetchApi<any>('/credentials',{method:'POST',body:data});
export const testCredential = (id:string) => fetchApi<any>(`/credentials/${id}/test`,{method:'POST'});
export const deleteCredential = (id:string) => fetchApi<any>(`/credentials/${id}`,{method:'DELETE'});
export const getSshHostKey = (assetId:string) => fetchApi<any>(`/credentials/assets/${assetId}/ssh-host-key`);
export const getSecurityEvents = () => fetchApi<any>('/security-events?page_size=100');
export const getExternalScopes = () => fetchApi<any[]>('/external-scopes');
export const createExternalScope = (data:any) => fetchApi<any>('/external-scopes',{method:'POST',body:data});
export const confirmExternalScope = (id:string) => fetchApi<any>(`/external-scopes/${id}/confirm`,{method:'POST'});
export const getSchedules = () => fetchApi<any[]>('/schedules');
export const createSchedule = (data:any) => fetchApi<any>('/schedules',{method:'POST',body:data});
export const deleteSchedule = (id:string) => fetchApi<any>(`/schedules/${id}`,{method:'DELETE'});

export const api = { ...dashboard, scans, findings, assets, ai, auth, setup, notifications, remediation, listAssets, listFindings, listScans, getFinding, getScan, getAsset, createScan, explainFinding, getDashboardSummary, getRiskTrend, getTopVulnerable, configureAI, getAIModels, quickPortScan, lookupCVE, checkSSL, dnsLookup, findSubdomains, getCredentials, createCredential, testCredential, deleteCredential, getSshHostKey, getSecurityEvents, getExternalScopes, createExternalScope, confirmExternalScope, getSchedules, createSchedule, deleteSchedule };
