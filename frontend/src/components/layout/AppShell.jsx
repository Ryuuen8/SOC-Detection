import TopBar from './TopBar.jsx'

const NAV=[['MONITOR',[['Overview','/'],['Alerts','/alerts'],['Events','/events']]],['INVESTIGATE',[['Kill Chains','/kill-chains'],['IOC Pivot','/ioc']]],['MANAGE',[['Agents','/agents'],['Detection Rules','/rules'],['Data Sources','/sources'],['Playbooks','/playbooks']]]]
const GLYPHS=['◫','⚑','≋','⌁','⌕','◉','▦','⇄','⛭']

export default function AppShell({collapsed,setCollapsed,health,path,pageTitle,alertCount,onNavigate,topBar,children}){
 const activeUrl = url => path === url
 return <div className="app"><aside className={`sidebar ${collapsed?'collapsed':''}`}><button className="brand" onClick={()=>onNavigate('/')}><span className="brandmark">S</span>{!collapsed&&<span>Signal<span className="brand-accent">Scope</span><small>SECURITY WORKBENCH</small></span>}</button><button className="collapse" onClick={()=>setCollapsed(!collapsed)}>{collapsed?'›':'‹'}</button>{NAV.map(([group,items])=><section className="nav-group" key={group}><div className="nav-caption">{!collapsed&&group}</div>{items.map(([label,url],i)=><button title={label} className={`nav-item ${activeUrl(url)?'active':''}`} key={url} onClick={()=>onNavigate(url)}><span className="nav-glyph">{GLYPHS[NAV.flatMap(x=>x[1]).findIndex(x=>x[1]===url)]}</span>{!collapsed&&label}{url==='/alerts'&&!collapsed&&<b>{alertCount}</b>}</button>)}</section>)}<div className="sidebar-foot">{!collapsed&&<><i className={health?'online':'offline'}/>{health?'API CONNECTED':'API DEGRADED'}<small>v2.0 · local</small></>}</div></aside>
  <main><TopBar {...topBar}/><div className="page">{children}</div></main></div>
}
