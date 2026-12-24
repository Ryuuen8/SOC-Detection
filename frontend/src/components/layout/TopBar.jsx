import {useEffect,useState} from 'react'
import {clearOidcSession,isOidcConfigured,beginOidcLogin,logoutOidc} from '../../auth/oidc.js'
import {getAuthMe,saveApiKey,saveBearerToken} from '../../api/client.js'
import {useAuth} from '../../auth/AuthContext.jsx'

const roleLabel = identity => {
  if (!identity) return '—'
  if (identity.auth_type === 'api_key') return 'API-KEY'
  const roles = identity.roles || []
  if (roles.includes('soc-admin')) return 'SOC-ADMIN'
  if (roles.includes('soc-operator')) return 'SOC-OPERATOR'
  if (roles.includes('soc-analyst')) return 'SOC-ANALYST'
  return (roles[0] || 'ANALYST').toUpperCase()
}

export default function TopBar({title,search,setSearch,range,setRange,refresh,setRefresh,density,setDensity,apiKey,setApiKey,bearerToken,setBearerToken,onNavigate,onRefresh}){
 const[credentialsOpen,setCredentialsOpen]=useState(false),[authError,setAuthError]=useState(''),[profile,setProfile]=useState(null)
 const auth=useAuth()
 const identity=auth.identity||profile
 const configured=isOidcConfigured()
 const username = identity?.username || identity?.email || 'analyst'
 const role = roleLabel(identity)
 const displayName = identity?.auth_type==='api_key'&&identity.roles?.includes('soc-admin') ? 'DEV-ADMIN' : username
 const subject = identity ? `${identity.subject||identity.sub||identity.key_name||username} · ${role} · ${identity.auth_type||'local'}` : 'Not signed in'
 useEffect(()=>{let active=true;getAuthMe().then(value=>{if(active){setProfile(value);auth.refresh()}}).catch(()=>{if(active)setProfile(null)});return()=>{active=false}},[apiKey,bearerToken,configured])
 const applyKey=()=>{clearOidcSession();saveApiKey(apiKey);saveBearerToken('');setBearerToken('');setCredentialsOpen(false);auth.refresh();onRefresh()}
 const applyBearer=()=>{clearOidcSession();saveBearerToken(bearerToken);setCredentialsOpen(false);auth.refresh();onRefresh()}
 const login=async()=>{setAuthError('');try{await beginOidcLogin()}catch(error){setAuthError(error.message)}}
 const signOut=()=>{const oidc=identity?.auth_type==='oidc';saveApiKey('');saveBearerToken('');setApiKey('');setBearerToken('');setProfile(null);setCredentialsOpen(false);if(oidc)logoutOidc();else clearOidcSession();auth.refresh();onRefresh()}
 return <><header className="topbar"><div className="crumb">SOC / <strong>{title}</strong></div><div className="top-actions">
   <div className="global-search"><span>⌕</span><input value={search} onChange={e=>setSearch(e.target.value)} onKeyDown={e=>e.key==='Enter'&&onNavigate(`/events?q=${encodeURIComponent(search)}`)} placeholder="Search alerts and events…"/><kbd>⌘ K</kbd></div>
   <select value={range} onChange={e=>setRange(e.target.value)} aria-label="Time range"><option>15m</option><option>1h</option><option>24h</option><option>7d</option><option>All</option></select>
   <select value={refresh} onChange={e=>setRefresh(e.target.value)} aria-label="Auto refresh"><option>Off</option><option>5s</option><option>15s</option><option>30s</option></select>
   <select value={density} onChange={e=>{setDensity(e.target.value);localStorage.setItem('siem-density',e.target.value)}} aria-label="Table density"><option value="comfortable">Comfortable</option><option value="compact">Compact</option></select>
   {identity?.authenticated&&<span className="identity-pill" title={subject} aria-label={subject}>{displayName} <small>· {role}</small></span>}
   {identity?.authenticated&&<button className="button secondary signout-button" onClick={signOut}>Sign out</button>}
   <button className="button secondary credential-button" title="Configure API key or OIDC token" onClick={()=>setCredentialsOpen(true)}>⚙ <span>Credentials</span></button>
  </div></header>{credentialsOpen&&<div className="modal-layer" onMouseDown={event=>event.target===event.currentTarget&&setCredentialsOpen(false)}><section className="modal-card credentials-modal"><div className="modal-heading"><div><div className="eyebrow">AUTHENTICATION</div><h2>API credentials</h2></div><button className="close" aria-label="Close credentials" onClick={()=>setCredentialsOpen(false)}>×</button></div><p className="muted">API keys remain available in single-operator mode. Keycloak login uses the configured SOC roles.</p>
  {configured&&<div className="keycloak-login"><b>{identity?.auth_type==='oidc'?`Signed in as ${identity.username}`:'Use your SOC account'}</b>{identity?.authenticated?<button className="button secondary" onClick={signOut}>Sign out</button>:<button className="button primary" onClick={login}>Sign in with Keycloak SSO</button>}</div>}
  {authError&&<div className="agent-error" role="alert">{authError}</div>}
  <details className="manual-credentials"><summary>Use API Key (Local Fallback) or paste a bearer token</summary><label>API key<input type="password" value={apiKey} onChange={event=>setApiKey(event.target.value)} placeholder="X-API-Key" autoComplete="off"/></label><button className="button secondary" onClick={applyKey}>Use API key</button><label>Bearer token<input type="password" value={bearerToken} onChange={event=>setBearerToken(event.target.value)} placeholder="Optional access token" autoComplete="off"/></label><button className="button secondary" onClick={applyBearer}>Use bearer token</button></details>
  <div className="credentials-subject"><b>Active subject:</b> <code className="mono" title={subject}>{subject}</code></div>
  <small>{identity?.authenticated?`Authenticated as ${role}`:bearerToken?'Bearer token is active':'API key is active'} · credentials are stored in this browser session.</small>
 </section></div>}</>}