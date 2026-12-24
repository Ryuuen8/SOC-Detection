import {lazy,Suspense,useCallback,useEffect,useMemo,useRef,useState} from 'react'
import {getAlerts,getEvents,getHealth,getRules,getSavedApiKey,getSavedBearerToken,bulkTriage as apiBulkTriage,patchAlertTriage,saveApiKey,saveBearerToken} from './api/client.js'
import {severityName} from './constants/mitre.js'
import {useAuth} from './auth/AuthContext.jsx'
import {completeOidcCallback,beginOidcLogin,clearOidcSession} from './auth/oidc.js'
import AppShell from './components/layout/AppShell.jsx'
import CommandPalette from './components/CommandPalette.jsx'
import OverviewPage from './pages/Overview.jsx'
import useVisibilityInterval from './hooks/useVisibilityInterval.js'

const AlertDrawer=lazy(()=>import('./components/alerts/AlertDrawer.jsx'))
const AlertsPage=lazy(()=>import('./pages/Alerts.jsx'))
const EventsPage=lazy(()=>import('./pages/Events.jsx'))
const KillChainsPage=lazy(()=>import('./pages/KillChains.jsx'))
const IocPivot=lazy(()=>import('./pages/IocPivot.jsx'))
const AgentsPage=lazy(()=>import('./pages/Agents.jsx'))
const RulesPage=lazy(()=>import('./pages/Rules.jsx'))
const SourcesPage=lazy(()=>import('./pages/Sources.jsx'))
const PlaybooksPage=lazy(()=>import('./pages/Playbooks.jsx'))

const routes=()=>location.pathname
const fmt=t=>t?new Date(t).toLocaleString(): '—'
const host=a=>a.host_name||a.host?.name||'—'
const src=a=>a.source_ip||a.source?.ip||'—'
const user=a=>a.user_name||'—'
const sev=a=>typeof a.severity==='number'?severityName(a.severity):String(a.severity||'INFO').toUpperCase()
const pageTitleFrom=path=>{const match=['/','/alerts','/events','/kill-chains','/ioc','/agents','/rules','/sources','/playbooks'].find(p=>p===path);return {'/':'Overview','/alerts':'Alerts','/events':'Events','/kill-chains':'Kill Chains','/ioc':'IOC Pivot','/agents':'Agents','/rules':'Detection Rules','/sources':'Data Sources','/playbooks':'Playbooks'}[match]||'Overview'}

function App(){
 const auth=useAuth()
 const [path,setPath]=useState(routes),[routeVersion,setRouteVersion]=useState(0),[health,setHealth]=useState(false),[alerts,setAlerts]=useState([]),[events,setEvents]=useState([]),[eventsHaveMore,setEventsHaveMore]=useState(false),[eventPage,setEventPage]=useState(1),[rules,setRules]=useState([]),[apiKey,setKey]=useState(getSavedApiKey()),[bearerToken,setBearerToken]=useState(getSavedBearerToken()),[search,setSearch]=useState(()=>new URLSearchParams(location.search).get('q')||''),[range,setRange]=useState('24h'),[refresh,setRefresh]=useState('15s'),[collapsed,setCollapsed]=useState(false),[selected,setSelected]=useState(null),[drawerTab,setDrawerTab]=useState('triage'),[timeline,setTimeline]=useState([]),[status,setStatus]=useState(()=>{try{return JSON.parse(localStorage.getItem('siem-triage-status')||'{}')}catch{return {}}}),[selectedAlerts,setSelectedAlerts]=useState([]),[showRepeats,setShowRepeats]=useState(false),[alertPage,setAlertPage]=useState(1),[dataError,setDataError]=useState(''),[authError,setAuthError]=useState(''),[fallbackKey,setFallbackKey]=useState(''),[authBusy,setAuthBusy]=useState(false),[viewMode,setViewMode]=useState(()=>localStorage.getItem('siem-view-mode')||'drawer'),[density,setDensity]=useState(()=>localStorage.getItem('siem-density')==='compact'?'compact':'comfortable'),[groupBursts,setGroupBursts]=useState(()=>localStorage.getItem('siem-group-bursts')==='true'),[excluded,setExcluded]=useState({})
 const healthCheckId=useRef(0)
 const checkHealth=useCallback(async()=>{const id=++healthCheckId.current;try{await getHealth();if(id===healthCheckId.current)setHealth(true)}catch{if(id===healthCheckId.current)setHealth(false)}},[])
 const refreshData=useCallback(async()=>{
  const needsEvents=path==='/events'||path==='/ioc',needsRules=path==='/'||path==='/rules'
  const eventRequest=path==='/events'?getEvents({limit:101,offset:(eventPage-1)*100}):needsEvents?getEvents({limit:250}):Promise.resolve([])
  const results=await Promise.allSettled([getAlerts(),eventRequest,needsRules?getRules():Promise.resolve(null)])
  setAlerts(results[0].status==='fulfilled'?results[0].value:[])
  if(results[1].status==='fulfilled'){const received=results[1].value;setEvents(path==='/events'?received.slice(0,100):received);setEventsHaveMore(path==='/events'&&received.length>100)}else{setEvents([]);setEventsHaveMore(false)}
  if(needsRules&&results[2].status==='fulfilled'&&results[2].value)setRules(results[2].value)
  const failure=results.find(result=>result.status==='rejected')
  setDataError(failure?(failure.reason?.status===401||failure.reason?.status===403?'The API requires a valid analyst API key. Open the key menu (⚙) to configure it.':failure.reason?.message||'Unable to load SIEM data from the API.'): '')
 },[path,eventPage])
 useEffect(()=>{if(location.pathname!=='/auth/callback'||!auth.config)return;completeOidcCallback().then(async returnTo=>{if(!returnTo)return;history.replaceState({},'',returnTo);setPath(location.pathname);setDataError('');const identity=await auth.refresh();if(!identity?.authenticated)setAuthError(auth.error||'The API did not accept the Keycloak session. Check the API OIDC issuer and audience settings.');refreshData()}).catch(error=>{history.replaceState({},'','/');setPath('/');setAuthError(error.message||'Keycloak sign-in failed.')})},[refreshData,auth.config])
 useEffect(()=>{const onPop=()=>{setPath(routes());setRouteVersion(value=>value+1);setSelected(null)};window.addEventListener('popstate',onPop);return()=>window.removeEventListener('popstate',onPop)},[])
 useEffect(()=>{refreshData();checkHealth();return()=>{healthCheckId.current++}},[refreshData,checkHealth,apiKey,bearerToken])
 const refreshInterval=refresh==='Off'?null:path==='/events'?Math.max(Number(refresh)*1000,60000):Number(refresh)*1000
 useVisibilityInterval(refreshData,refreshInterval)
 useVisibilityInterval(checkHealth,10000)
 useEffect(()=>{if(!localStorage.getItem('siem-group-bursts')&&alerts.length)setGroupBursts(alerts.length>25)},[alerts.length])
 const go=(p)=>{history.pushState({},'',p);const target=new URL(p,location.href);setPath(target.pathname);setRouteVersion(value=>value+1);setSelected(null);if(target.searchParams.has('q'))setSearch(target.searchParams.get('q')||'')}
 const openAlert=async a=>{setSelected(a);setDrawerTab('triage');setTimeline([]);if(a.host_name){let start=a.timestamp?new Date(new Date(a.timestamp).getTime()-5*60000).toISOString():undefined,end=a.timestamp?new Date(new Date(a.timestamp).getTime()+5*60000).toISOString():undefined;getEvents({host_name:a.host_name,start,end,limit:200}).then(setTimeline).catch(()=>{})}}
 const filteredAlerts=useMemo(()=>alerts.filter(a=>{const q=new URLSearchParams(location.search),t=q.get('tactic'),rule=q.get('rule');return(!t||a.mitre_tactic===t)&&(!rule||String(a.rule_id)===rule)&&(!search||JSON.stringify(a).toLowerCase().includes(search.toLowerCase()))}),[alerts,search,path])
 const excludedMatch=(a,ex)=>{for(const [kind,vals] of Object.entries(ex||{})){const v=kind==='source.ip'?src(a):kind==='host.name'?host(a):kind==='detected_tool'?a.detected_tool:kind==='user.name'?user(a):'';if(vals.includes(v))return true}return false}
 const matchingAlerts=useMemo(()=>filteredAlerts.filter(a=>(!status.severity||sev(a)===status.severity)&&(!status.tactic||a.mitre_tactic===status.tactic)&&(!status.tool||a.detected_tool===status.tool)&&(!status.host||host(a).toLowerCase().includes(status.host.toLowerCase()))&&(!status.rule||String(a.rule_id).includes(status.rule))&&(!status.ip||src(a)===status.ip)&&(!status.user||user(a)===status.user)&&(!status.triage||(status.triage==='open'?['new','investigating'].includes(a.triage_status||'new'):(a.triage_status||'new')===status.triage))&&!excludedMatch(a,excluded)),[filteredAlerts,status,excluded])
 const visibleAlerts=useMemo(()=>{const groups=new Map();for(const a of matchingAlerts){const entity=host(a)!=='—'||src(a)!=='—'?`${host(a)}|${src(a)}`:a.alert_id;const bucket=Math.floor(new Date(a.timestamp).getTime()/900000);const key=`${a.rule_id}|${entity}|${bucket}`;const current=groups.get(key);if(current)current.repeat_count=(current.repeat_count||1)+1;else groups.set(key,{...a,repeat_count:1})}return Array.from(groups.values())},[matchingAlerts,showRepeats])
 useEffect(()=>setAlertPage(page=>Math.min(page,Math.max(1,Math.ceil(visibleAlerts.length/100)))),[visibleAlerts.length])
 const tools=useMemo(()=>Array.from(new Set(alerts.map(a=>a.detected_tool).filter(Boolean))).sort(),[alerts])
 const pageTitle=pageTitleFrom(path)
 const signInWithKeycloak=async()=>{setAuthBusy(true);setAuthError('');try{await beginOidcLogin()}catch(error){setAuthError(error.message||'Could not start Keycloak sign-in.')}finally{setAuthBusy(false)}}
 const useFallbackKey=async event=>{event.preventDefault();const value=fallbackKey.trim();if(!value)return;setAuthError('');clearOidcSession();saveBearerToken('');saveApiKey(value);setBearerToken('');setKey(value);const identity=await auth.refresh();if(!identity?.authenticated)setAuthError('That API key was not accepted. Check the key and try again.')}
 if(path==='/auth/callback'&&!auth.identity?.authenticated)return <AuthGate busy fallbackKey={fallbackKey} setFallbackKey={setFallbackKey} onFallback={useFallbackKey} completing error={authError} onLogin={signInWithKeycloak}/>
 if(auth.config?.oidc_enabled&&!auth.identity?.authenticated)return <AuthGate busy={authBusy} error={authError} onLogin={signInWithKeycloak} fallbackKey={fallbackKey} setFallbackKey={setFallbackKey} onFallback={useFallbackKey}/>
 return <div className="app"><AppShell collapsed={collapsed} setCollapsed={setCollapsed} health={health} path={path} pageTitle={pageTitle} alertCount={alerts.length} onNavigate={go} topBar={{title:pageTitle,search,setSearch,range,setRange,refresh,setRefresh,density,setDensity,apiKey,setApiKey:setKey,bearerToken,setBearerToken,onNavigate:go,onRefresh:refreshData}}>
  <Suspense fallback={<div className="panel route-loading" role="status">Loading view…</div>}>
   {path==='/'&&<OverviewPage alerts={alerts} rules={rules} range={range} go={go}/>}
   {path==='/alerts'&&<AlertsPage key={routeVersion} alerts={alerts} search={search} setSearch={setSearch} status={status} setStatus={setStatus} tools={tools} go={go} openAlert={openAlert} selectedAlerts={selectedAlerts} setSelectedAlerts={setSelectedAlerts} bulkTriage={apiBulkTriage} refreshData={refreshData} density={density} viewMode={viewMode} setViewMode={setViewMode} groupBursts={groupBursts} setGroupBursts={setGroupBursts} selected={selected} setSelected={setSelected} drawerTab={drawerTab} setDrawerTab={setDrawerTab} timeline={timeline} patchAlertTriage={patchAlertTriage} setAlerts={setAlerts} excluded={excluded} setExcluded={setExcluded}/>}
   {path==='/events'&&<EventsPage events={events} go={go} search={search} setSearch={setSearch} page={eventPage} hasMore={eventsHaveMore} onPage={setEventPage}/>}
   {path==='/kill-chains'&&<KillChainsPage alerts={alerts} onSelect={openAlert}/>}
   {path==='/ioc'&&<IocPivot alerts={alerts} events={events} search={search} setSearch={setSearch} onSelect={openAlert}/>}
   {path==='/agents'&&<AgentsPage/>}
   {path==='/rules'&&<RulesPage rules={rules}/>}
   {path==='/sources'&&<SourcesPage health={health} onNavigate={()=>go('/agents')}/>}
   {path==='/playbooks'&&<PlaybooksPage/>}
  </Suspense>
 </AppShell>{selected&&viewMode!=='split'&&<Suspense fallback={null}><AlertDrawer alert={selected} tab={drawerTab} setTab={setDrawerTab} close={()=>setSelected(null)} timeline={timeline} status={status[selected.alert_id]||'New'} setStatus={v=>setStatus(prev=>{const next={...prev,[selected.alert_id]:v};localStorage.setItem('siem-triage-status',JSON.stringify(next));return next})}/></Suspense>}<CommandPalette go={go} setRange={setRange} refreshData={refreshData} alerts={alerts} rules={rules}/></div>
}
function AuthGate({busy,completing,error,onLogin,fallbackKey,setFallbackKey,onFallback}){return <div className="auth-gate"><section className="auth-card"><div className="auth-brand"><span className="brandmark">S</span><span>Signal<span className="brand-accent">Scope</span><small>SECURITY WORKBENCH</small></span></div><div className="auth-lock">⌑</div><div className="eyebrow">SECURE SOC ACCESS</div><h1>{completing?'Signing you in':'Sign in to your workspace'}</h1><p>{completing?'Keycloak authenticated your account. Finishing secure access to SignalScope…':'Use your organization’s Keycloak account to access alerts, investigations, and agent controls.'}</p>{error&&<div className="agent-error" role="alert">{error}</div>}<button className="button primary auth-login" onClick={onLogin} disabled={busy}>{completing?'Completing sign-in…':busy?'Connecting to Keycloak…':'Continue with Keycloak'}<span>→</span></button>{!completing&&<><div className="auth-provider-note"><i/> Single sign-on · OIDC protected</div><details className="auth-fallback"><summary>Use a local API key</summary><form onSubmit={onFallback}><label htmlFor="fallback-api-key">Analyst API key</label><input id="fallback-api-key" type="password" autoComplete="current-password" value={fallbackKey} onChange={event=>setFallbackKey(event.target.value)} placeholder="Enter API key"/><button className="button secondary" disabled={!fallbackKey.trim()}>Continue with API key</button></form></details></>}</section><footer>SignalScope SOC · Authentication provided by Keycloak</footer></div>}
function collapseRepeatedAlerts(rows,showAll){if(showAll)return rows;const groups=new Map();for(const a of rows){const entity=host(a)!=='—'||src(a)!=='—'?`${host(a)}|${src(a)}`:a.alert_id;const bucket=Math.floor(new Date(a.timestamp).getTime()/900000);const key=`${a.rule_id}|${entity}|${bucket}`;const current=groups.get(key);if(current)current.repeat_count=(current.repeat_count||1)+1;else groups.set(key,{...a,repeat_count:1})}return Array.from(groups.values())}
export default App