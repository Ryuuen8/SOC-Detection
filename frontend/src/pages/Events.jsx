import {Fragment,useMemo,useRef,useState} from 'react'
import {createAgentAction,getAgents} from '../api/client.js'
import {ValueBadge} from '../components/alerts/AlertsTable.jsx'

const fmt=t=>t?new Date(t).toLocaleString():'—'
const host=e=>e.host?.name||'—'
const src=e=>e.source?.ip||'—'
const user=e=>e.user?.name||e.user_name||'—'
const fieldValue=(event,kind)=>kind==='source.ip'?src(event):kind==='host.name'?host(event):kind==='detected_tool'?(event.detected_tool||'—'):kind==='user.name'?user(event):'—'

export default function EventsView({events,go,search,setSearch,page,hasMore,onPage}){
 const [expanded,setExpanded]=useState('')
 const [popover,setPopover]=useState(null)
 const [toast,setToast]=useState(null)
 const [c,setC]=useState('All')
 const [valueFilters,setValueFilters]=useState({})
 const [excluded,setExcluded]=useState({})
 const searchRef=useRef(null)
 const hostPivot=new URLSearchParams(location.search).get('host')
 const showToast=(msg,type='ok')=>{setToast({msg,type});setTimeout(()=>setToast(null),4000)}
 const rows=useMemo(()=>events.filter(e=>{
  if(hostPivot&&e.host?.name!==hostPivot&&e.labels?.['ingest.agent_id']!==hostPivot)return false
  if(search&&!JSON.stringify(e).toLowerCase().includes(search.toLowerCase()))return false
  if(c!=='All'&&String(e.event_category||e['event.category']||'').toLowerCase()!==c.toLowerCase())return false
  for(const [kind,value] of Object.entries(valueFilters))if(value&&fieldValue(e,kind)!==value)return false
  for(const [kind,values] of Object.entries(excluded))if(values.includes(fieldValue(e,kind)))return false
  return true
 }),[events,hostPivot,search,c,valueFilters,excluded])
 const handlePivot=async(kind,value,action)=>{
  setPopover(null)
  if(action==='filter'){setValueFilters(prev=>({...prev,[kind]:value}));onPage(1);showToast(`Filtering ${kind}: ${value}`);return}
  if(action==='exclude'){setExcluded(prev=>({...prev,[kind]:[...new Set([...(prev[kind]||[]),value])]}));onPage(1);showToast(`Excluding ${value}`);return}
  if(action==='pivot'){kind==='host.name'?go(`/alerts?host=${encodeURIComponent(value)}`):kind==='source.ip'?go(`/ioc?q=${encodeURIComponent(value)}`):go(`/ioc?q=${encodeURIComponent(value)}`);showToast(`Pivoting to ${value}`);return}
  if(action==='soar'){if(kind!=='source.ip'&&kind!=='host.name'){showToast('SOAR containment applies to IPs and hosts','error');return}
   try{const hostname=kind==='host.name'?value:(rows.find(e=>src(e)===value)?.host?.name||null);const agents=hostname?await getAgents({q:hostname,limit:5}):[];const agent=agents.find(a=>a.hostname===hostname)||agents[0];if(!agent)throw new Error('No enrolled agent linked to this value');const task=await createAgentAction(agent.agent_id,{action:kind==='source.ip'?'block_ip':'isolate_host',parameters:kind==='source.ip'?{ip:value,ttl_seconds:3600}:{host:hostname}});showToast(`SOAR task ${task.task_id} dispatched (${task.status})`)}catch(err){showToast(err.detail||err.message||'SOAR action failed','error')}}
 }
 return <><div className="page-head"><div><div className="eyebrow">TELEMETRY</div><h1>Events</h1><p>Explore normalized telemetry and detection context</p></div><button className="button secondary" onClick={()=>onPage(1)}>↻ Refresh</button></div>
 {hostPivot&&<div className="callout host-pivot"><b>Host pivot</b><span>Showing events for {hostPivot}</span></div>}
 {toast&&<div className="callout" role="status" style={{marginBottom:10,borderColor:'#bbf7d0',background:'#f0fdf4',color:'#166534'}}><span>{toast.msg}</span></div>}
 <div className="filters event-filters"><input ref={searchRef} value={search} onChange={e=>{setSearch(e.target.value);onPage(1)}} placeholder="Search this page of events…"/>{['host.name','event.category','source.ip','dns.query_name','process.name'].map(x=><button className="chip" key={x} onClick={()=>{setSearch(search?`${search} ${x}`:x);onPage(1)}}>{x}</button>)}</div>
 <div className="tabs">{['All','Process','Network','Web','DNS','File','Auth'].map(x=><button key={x} className={c===x?'selected':''} onClick={()=>{setC(x);onPage(1)}}>{x}</button>)}</div>
 <div className="panel table-panel"><div className="table-summary">{rows.length} events <span>Page {page} · newest first · click to expand</span></div><div className="table-wrap"><table><thead><tr><th>TIME</th><th>HOST</th><th>CATEGORY</th><th>EVENT DETAILS</th><th style={{width:60}}>Pivot</th></tr></thead><tbody>{rows.map(e=><Fragment key={e.event_id}><tr onClick={()=>setExpanded(expanded===e.event_id?'':e.event_id)}><td className="mono">{fmt(e.timestamp)}</td><td className="mono"><ValueBadge value={host(e)} kind="host.name" onOpen={(kind,v,r)=>setPopover({kind,value:v,rect:r})}/></td><td><span className="tag">{e.event_category||e['event.category']}</span></td><td className="event-summary">{[e.process?.command_line,e.http?.method&&`${e.http.method} ${e.http.path}`,e.dns?.query_name,`${e.source?.ip||''} → ${e.destination?.ip||''}${e.destination?.port?`:${e.destination.port}`:''}`].filter(Boolean).map(v=><span className="inline-chip" key={v} title={v}>{v.length>240?`${v.slice(0,240)}…`:v}</span>)}<div className="event-pivots">{['detected_tool','user.name'].map(kind=><ValueBadge key={kind} value={fieldValue(e,kind)} kind={kind} onOpen={(pivotKind,v,r)=>setPopover({kind:pivotKind,value:v,rect:r})}/>)}</div></td><td><ValueBadge value={src(e)} kind="source.ip" onOpen={(kind,v,r)=>setPopover({kind,value:v,rect:r})}/></td></tr>{expanded===e.event_id&&<tr className="expanded"><td colSpan="5"><pre>{JSON.stringify(e,null,2)}</pre></td></tr>}</Fragment>)}</tbody></table>{!rows.length&&<div className="empty">No events returned by the API</div>}</div><div className="pagination"><span>{rows.length?`Showing ${(page-1)*100+1}–${(page-1)*100+rows.length}`:'0 results'}</span><div><button disabled={page<=1} onClick={()=>onPage(page-1)}>← Previous</button><b>Page {page}</b><button disabled={!hasMore} onClick={()=>onPage(page+1)}>Next →</button></div></div></div>
 {popover&&(<div className="pivot-popover" style={{left:Math.max(10,Math.min(window.innerWidth-230,popover.rect.left)),top:Math.min(window.innerHeight-260,popover.rect.bottom+8)}} onMouseDown={e=>e.stopPropagation()}>
   <div className="pivot-head"><span className="pivot-kind">{popover.kind}</span><span className="pivot-value" title={popover.value}>{popover.value}</span></div>
   <button className="pivot-action" onClick={()=>handlePivot(popover.kind,popover.value,'filter')}>
<b>Filter +</b> show only this value<span className="cp-hint">filter</span></button>
   <button className="pivot-action" onClick={()=>handlePivot(popover.kind,popover.value,'exclude')}>
<b>Exclude −</b> remove this value<span className="cp-hint">exclude</span></button>
   <div className="pivot-divider"/>
   <button className="pivot-action" onClick={()=>handlePivot(popover.kind,popover.value,'pivot')}>
<b>Pivot</b> to IOC / Forensics<span className="cp-hint">navigate</span></button>
   <button className="pivot-action" disabled={!['source.ip','host.name'].includes(popover.kind)} onClick={()=>handlePivot(popover.kind,popover.value,'soar')}>
<b>SOAR</b> {popover.kind==='source.ip'?'Block IP':popover.kind==='host.name'?'Isolate Host':'Unavailable'}<span className="cp-hint">contain</span></button>
   <button className="pivot-action" onClick={()=>setPopover(null)} style={{color:'#64748b'}}>Cancel</button>
 </div>)}</>}