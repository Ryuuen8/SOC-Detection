import {clearOidcSession,getOidcAccessToken,readOidcSession} from './oidc.js'
const base = (import.meta.env.VITE_API_BASE_URL || '/api').replace(/\/$/, '')
export const getSavedApiKey = () => localStorage.getItem('siem-api-key') || import.meta.env.VITE_API_KEY || ''
export const getSavedBearerToken = () => readOidcSession()?.access_token || localStorage.getItem('siem-bearer-token') || ''
export function saveApiKey(value) { const v=value.trim(); v ? localStorage.setItem('siem-api-key',v) : localStorage.removeItem('siem-api-key') }
export function saveBearerToken(value) { const v=value.trim(); v ? localStorage.setItem('siem-bearer-token',v) : localStorage.removeItem('siem-bearer-token') }
async function request(path, options={}) {
  const headers = new Headers(options.headers || {}), key=getSavedApiKey(), bearer=getSavedBearerToken()
  const oidcToken=await getOidcAccessToken()
  if (oidcToken||bearer) { headers.delete('X-API-Key'); headers.set('Authorization',`Bearer ${oidcToken||bearer}`) }
  else if (key) headers.set('X-API-Key',key)
  const res=await fetch(`${base}${path}`,{...options,headers})
  if(!res.ok) { let body={};try{body=await res.json()}catch{} const e=new Error(body.detail||`API request failed (${res.status})`); e.status=res.status;e.detail=body.detail; throw e }
  return res.status===204 ? null : res.json()
}
export function clearOidcCredentials(){clearOidcSession()}
export const getHealth=()=>request('/v1/health')
export const getAuthMe=()=>request('/v1/auth/me')
export const getAlerts=(filters={})=>request(`/v1/alerts?${new URLSearchParams({limit:'1000',...filters})}`)
export const getRules=()=>request('/v1/rules')
export const getAgents=(filters={})=>request(`/v1/agents?${new URLSearchParams(Object.fromEntries(Object.entries(filters).filter(([,v])=>v!==''&&v!=null)))}`)
export const getEvents=(filters={})=>request(`/v1/events?${new URLSearchParams(Object.fromEntries(Object.entries(filters).filter(([,v])=>v!==''&&v!=null)))}`)
export const getAlertEvents=id=>request(`/v1/alerts/${encodeURIComponent(id)}/events`)
export const patchAlertTriage=(id,payload)=>request(`/v1/alerts/${encodeURIComponent(id)}/triage`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})
export const bulkTriage=payload=>request('/v1/alerts/bulk-triage',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})
export const getForensicContext=(id,window_minutes=5)=>request(`/v1/forensics/alerts/${encodeURIComponent(id)}/context?window_minutes=${window_minutes}`)
export const searchForensics=q=>request(`/v1/forensics/search?q=${encodeURIComponent(q)}`)
export const getAgent = agentId => request(`/v1/agents/${encodeURIComponent(agentId)}`)
export const createAgent = payload => request('/v1/agents', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
export const patchAgent = (agentId, payload) => request(`/v1/agents/${encodeURIComponent(agentId)}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
export const deleteAgent = agentId => request(`/v1/agents/${encodeURIComponent(agentId)}`, { method: 'DELETE' })
export const rotateAgentKey = agentId => request(`/v1/agents/${encodeURIComponent(agentId)}/keys/rotate`, { method: 'POST' })
export const getAgentConfig = agentId => request(`/v1/agents/${encodeURIComponent(agentId)}/config/admin`)
export const putAgentConfig = (agentId, config) => request(`/v1/agents/${encodeURIComponent(agentId)}/config`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({config}) })
export const getAgentGroupConfig = group => request(`/v1/agent-groups/${encodeURIComponent(group)}/config`)
export const putAgentGroupConfig = (group, config) => request(`/v1/agent-groups/${encodeURIComponent(group)}/config`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({config}) })
export const createAgentAction = (agentId, payload) => request(`/v1/agents/${encodeURIComponent(agentId)}/actions`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
export const getAgentActions = agentId => request(`/v1/agents/${encodeURIComponent(agentId)}/actions`)
export const getIpIntel = ip => request(`/v1/intel/ip/${encodeURIComponent(ip)}`)
export const getIocs = (filters={}) => request(`/v1/intel/iocs?${new URLSearchParams(Object.fromEntries(Object.entries(filters).filter(([,v])=>v!==''&&v!=null)))}`)
export const createIoc = payload => request('/v1/intel/iocs', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
export const deleteIoc = ip => request(`/v1/intel/iocs/${encodeURIComponent(ip)}`, { method: 'DELETE' })
