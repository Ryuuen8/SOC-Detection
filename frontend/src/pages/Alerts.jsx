import {useEffect,useMemo,useRef,useState} from 'react'
import {createAgentAction,getAgents} from '../api/client.js'
import {TACTICS} from '../constants/mitre.js'
import AlertTable from '../components/alerts/AlertsTable.jsx'
import AlertDrawer from '../components/alerts/AlertDrawer.jsx'

const host=a=>a.host_name||a.host?.name||'—'
const src=a=>a.source_ip||a.source?.ip||'—'
const user=a=>a.user_name||a.user?.name||'—'
const sev=a=>typeof a.severity==='number'?(a.severity>=15?'CRITICAL':a.severity>=11?'HIGH':a.severity>=7?'MEDIUM':a.severity>=4?'LOW':'INFO'):String(a.severity||'INFO').toUpperCase()
const fmt=t=>t?new Date(t).toLocaleString():'—'
const BURST_WINDOW=5*60000,PAGE_SIZE=100

export default function AlertsPage({alerts=[],search,setSearch,status,setStatus,tools,go,openAlert,selectedAlerts,setSelectedAlerts,bulkTriage,refreshData,density,viewMode,setViewMode,groupBursts,setGroupBursts,selected,setSelected,drawerTab,setDrawerTab,timeline,patchAlertTriage,setAlerts,excluded,setExcluded}){
 const searchInputRef=useRef()
 const [alertPage,setAlertPage]=useState(1)
 const [focused,setFocused]=useState(-1)
 const [expanded,setExpanded]=useState(new Set())
 const [popover,setPopover]=useState(null)
 const [toast,setToast]=useState(null)
 const rowRefs=useRef(new Map())

 const showToast=(msg,type='ok')=>{setToast({msg,type});setTimeout(()=>setToast(null),4000)}

 const focusRow=i=>{setFocused(i);const r=rowRefs.current.get(i);r?.scrollIntoView?.({block:'nearest'})}

 const routeSearch=location.search
 const matching=useMemo(()=>{
  const params=new URLSearchParams(routeSearch)
  const query=(params.get('q')||search).toLowerCase().trim()
  const ip=status.ip,tactic=status.tactic,tool=status.tool,h=status.host,rule=status.rule,triage=status.triage,u=status.user
  const ex=excluded
  return alerts.filter(a=>{
   if(ip&&src(a)!==ip)return false
   if(u&&user(a)!==u)return false
   if((params.get('tactic')||tactic)&&a.mitre_tactic!==(params.get('tactic')||tactic))return false
   if((params.get('tool')||tool)&&a.detected_tool!==(params.get('tool')||tool))return false
   if((params.get('host')||h)&&!host(a).toLowerCase().includes(String(params.get('host')||h).toLowerCase()))return false
   if((params.get('rule')||rule)&&!String(a.rule_id).includes(params.get('rule')||rule))return false
   if(status.severity&&sev(a)!==status.severity)return false
   if(triage==='open'){
    if(!['new','investigating'].includes(a.triage_status||'new'))return false
   }else if(triage&&(a.triage_status||'new')!==triage){
    return false
   }
   if(query&&!JSON.stringify(a).toLowerCase().includes(query))return false
   for(const [kind,vals] of Object.entries(ex)){const v=kind==='source.ip'?src(a):kind==='host.name'?host(a):kind==='detected_tool'?a.detected_tool:kind==='user.name'?user(a):'';if(vals.includes(v))return false}
   return true
  })
 },[alerts,status,excluded,routeSearch,search])

 const groups=useMemo(()=>{
  if(!groupBursts)return matching.map(a=>({...a,burst:false}))
  const sorted=[...matching].sort((a,b)=>new Date(a.timestamp)-new Date(b.timestamp))
  const out=[],latestByKey=new Map()
  for(const a of sorted){
   const identity=`${a.rule_number??a.rule_id}|${src(a)}|${host(a)}`
   const time=new Date(a.timestamp)
   const previous=latestByKey.get(identity)
   if(previous&&time-previous.last<=BURST_WINDOW){previous.items.push(a);previous.last=time}
   else{
    const group={key:`${identity}|${a.alert_id}`,items:[a],first:time,last:time}
    out.push(group)
    latestByKey.set(identity,group)
   }
  }
  return out.map(g=>({...g.items[0],burst:g.items.length>1,burstCount:g.items.length,burstFirst:g.first,burstLast:g.last,burstKey:g.key,burstItems:g.items}))
 },[matching,groupBursts])

 const collapsedCount=useMemo(()=>groups.reduce((sum,row)=>sum+Math.max(0,(row.burstCount||1)-1),0),[groups])
 const expandedRows=useMemo(()=>groups.flatMap(row=>row.burst&&expanded.has(row.burstKey)?[row,...row.burstItems.slice(1).map(item=>({...item,burstChild:true,burstParent:row.burstKey}))]:[row]),[groups,expanded])
 const displayRows=useMemo(()=>expandedRows.slice((alertPage-1)*PAGE_SIZE,alertPage*PAGE_SIZE),[expandedRows,alertPage])

 useEffect(()=>{setAlertPage(1)},[groups])
 useEffect(()=>{setFocused(value=>Math.min(value,displayRows.length-1))},[displayRows.length])
 useEffect(()=>{if(focused>=0)focusRow(focused)},[focused])

 // Keyboard triage: / j k e x
 useEffect(()=>{
  const onKey=e=>{
   const target=e.target,typing=target.tagName&&['INPUT','TEXTAREA','SELECT'].includes(target.tagName)
   if(document.querySelector('.command-palette-layer,.modal-layer'))return
   if(!typing&&e.key==='/'){e.preventDefault();searchInputRef.current?.focus();return}
   if(!displayRows.length)return
   if(typing)return
   if(e.key==='ArrowDown'||e.key==='j'){e.preventDefault();const next=Math.min(focused+1,displayRows.length-1);focusRow(next);const row=displayRows[next];if(row)openAlert(row.burstItems?.[0]||row);return}
   if(e.key==='ArrowUp'||e.key==='k'){e.preventDefault();const next=Math.max(0,focused-1);focusRow(next);const row=displayRows[next];if(row)openAlert(row.burstItems?.[0]||row);return}
   if(e.key==='Enter'){e.preventDefault();const r=displayRows[focused];if(r){if(r.burst){toggleBurst(r)}else{openAlert(r)}}return}
   if(e.key==='e'){e.preventDefault();triageFocused('investigating');return}
   if(e.key==='x'){e.preventDefault();toggleFocusedSelection();return}
  }
  window.addEventListener('keydown',onKey)
  return()=>window.removeEventListener('keydown',onKey)
 },[displayRows,focused,openAlert])

 useEffect(()=>{localStorage.setItem('siem-view-mode',viewMode)},[viewMode])

 const toggleBurst=row=>{setExpanded(prev=>{const next=new Set(prev);next.has(row.burstKey)?next.delete(row.burstKey):next.add(row.burstKey);return next})}
 const triageFocused=async(statusValue)=>{
  const row=displayRows[focused];if(!row)return
  const r=row.burstItems?.[0]||row
  if(row.burstChild)return
  try{const updated=await patchAlertTriage(r.alert_id,{triage_status:statusValue});setAlerts(list=>list.map(x=>x.alert_id===r.alert_id?{...x,...updated,triage_status:updated.triage_status,assigned_to:updated.assigned_to}:x));showToast(`Rule ${r.rule_id} → ${statusValue}`)}catch(err){showToast(err.detail||err.message||'Triage failed','error')}
 }

 const toggleFocusedSelection=()=>{
  const r=displayRows[focused];if(!r||r.burstChild)return
  const ids=r.burst?(r.burstItems||[]).map(item=>item.alert_id):[r.alert_id]
  const allSelected=ids.every(id=>selectedAlerts.includes(id))
  setSelectedAlerts(allSelected?selectedAlerts.filter(id=>!ids.includes(id)):[...new Set([...selectedAlerts,...ids])])
 }

 // Pivot popover actions
 const fieldFor=kind=>kind==='source.ip'?'ip':kind==='host.name'?'host':kind==='detected_tool'?'tool':'user'
 const handlePivot=async(kind,value,action)=>{
  setPopover(null)
  if(action==='filter'){setStatus(prev=>({...prev,[fieldFor(kind)]:value}));setAlertPage(1);showToast(`Filtering ${kind}: ${value}`);return}
  if(action==='exclude'){setExcluded(prev=>{const next={...prev,[kind]:[...(prev[kind]||[]),value]};return next});showToast(`Excluding ${value}`);return}
  if(action==='pivot'){if(kind==='source.ip'){go(`/ioc?q=${encodeURIComponent(value)}`)}else if(kind==='host.name'){go(`/alerts?host=${encodeURIComponent(value)}`)}else{go(`/ioc?q=${encodeURIComponent(value)}`)}showToast(`Pivoting to ${value}`);return}
  if(action==='soar'){if(kind!=='source.ip'&&kind!=='host.name'){showToast('SOAR containment applies to IPs and hosts','error');return}
   try{let hostname=kind==='host.name'?value:null;if(!hostname){const hit=matching.find(a=>src(a)===value);hostname=hit?host(hit):null}const rows=hostname?await getAgents({q:hostname,limit:5}):[];const agent=rows.find(r=>r.hostname===hostname)||rows[0];if(!agent)throw new Error('No enrolled agent linked to this value');const task=await createAgentAction(agent.agent_id,{action:kind==='source.ip'?'block_ip':'isolate_host',parameters:kind==='source.ip'?{ip:value,ttl_seconds:3600}:{host:hostname},alert_id:selected?.alert_id});showToast(`SOAR task ${task.task_id} dispatched (${task.status})`)}catch(err){showToast(err.detail||err.message||'SOAR action failed','error')}}
 }

 const bulkMark=async(triage_status)=>{
  if(!selectedAlerts.length)return
  const count=selectedAlerts.length
  try{await bulkTriage({alert_ids:selectedAlerts,triage_status});setSelectedAlerts([]);refreshData();showToast(`${count} alerts marked ${triage_status.replace('_',' ')}`)}catch(error){showToast(error.detail||error.message||'Bulk triage failed','error')}
 }

 return <div className="alerts-page"><div className="page-head"><div><div className="eyebrow">DETECTIONS</div><h1>Alerts</h1><p>Prioritize and investigate active detections</p></div><div style={{display:'flex',alignItems:'center',gap:10,flexWrap:'wrap'}}>
   <button className="button secondary" onClick={refreshData}>↻ Refresh</button>
   <div className="view-toggle"><button className={viewMode==='drawer'?'active':''} onClick={()=>setViewMode('drawer')}>Drawer</button><button className={viewMode==='split'?'active':''} onClick={()=>setViewMode('split')}>Split Pane</button></div>
   <label className="repeat-toggle" style={{marginLeft:10,fontSize:'9px',color:'#64748b',fontWeight:650}}><input type="checkbox" checked={groupBursts} onChange={e=>{const v=e.target.checked;setGroupBursts(v);localStorage.setItem('siem-group-bursts',JSON.stringify(v))}}/> Group bursts (×N)</label>
  </div></div>
 {toast&&<div className="callout" role="status" style={{marginBottom:10,borderColor:toast.type==='error'?'#fecaca':'#bbf7d0',background:toast.type==='error'?'#fff7f7':'#f0fdf4',color:toast.type==='error'?'#991b1b':'#166534'}}><b>{toast.type==='error'?'Error':''}</b><span>{toast.msg}</span></div>}
 <div className="tabs">{[['','All'],['open','Open / New'],['investigating','Investigating'],['true_positive','True Positive'],['false_positive','False Positive']].map(([value,label])=><button key={value} className={(status.triage||'')===value?'selected':''} onClick={()=>{setAlertPage(1);setStatus({...status,triage:value})}}>{label}</button>)}</div>
 <div className="filters"><input ref={searchInputRef} value={search} onChange={e=>{setSearch(e.target.value);setAlertPage(1)}} placeholder="Search alert text…"/><select value={status.severity||''} onChange={e=>{setAlertPage(1);setStatus({...status,severity:e.target.value})}}><option value="">All severities</option>{['CRITICAL','HIGH','MEDIUM','LOW','INFO'].map(x=><option key={x}>{x}</option>)}</select><select value={status.tactic||''} onChange={e=>{setAlertPage(1);setStatus({...status,tactic:e.target.value})}}><option value="">All tactics</option>{TACTICS.map(t=><option key={t.id}>{t.name}</option>)}</select><select value={status.tool||''} onChange={e=>{setAlertPage(1);setStatus({...status,tool:e.target.value})}}><option value="">All tools</option>{tools.map(t=><option key={t}>{t}</option>)}</select><input value={status.host||''} placeholder="Host" onChange={e=>{setAlertPage(1);setStatus({...status,host:e.target.value})}}/><input value={status.rule||''} placeholder="Rule ID" onChange={e=>{setAlertPage(1);setStatus({...status,rule:e.target.value})}}/></div>
 <div className="panel table-panel"><div className="table-summary">{displayRows.length} of {expandedRows.length} alert rows <span>{collapsedCount} burst events collapsed into groups · {selectedAlerts.length} selected</span>{selectedAlerts.length>0&&<><button className="button secondary" onClick={()=>bulkMark('false_positive')}>Mark false positive</button><button className="button secondary" onClick={()=>bulkMark('true_positive')}>Mark true positive</button></>}</div>
 <div className="table-wrap"><AlertTable rows={displayRows} onSelect={openAlert} selected={selectedAlerts} setSelected={setSelectedAlerts} density={density} focused={focused} rowRefs={rowRefs} expandedBursts={expanded} onParentToggle={toggleBurst} onPivotOpen={(kind,value,rect)=>setPopover({kind,value,rect})}/></div>
 {displayRows.length>0&&<div style={{display:'flex',justifyContent:'center',gap:6,padding:'8px 14px',fontSize:'10px',color:'#64748b'}}>Page {alertPage} of {Math.max(1,Math.ceil(expandedRows.length/PAGE_SIZE))}{alertPage>1&&<button className="button secondary" onClick={()=>setAlertPage(p=>Math.max(1,p-1))}>←</button>}{alertPage<Math.ceil(expandedRows.length/PAGE_SIZE)&&<button className="button secondary" onClick={()=>setAlertPage(p=>Math.min(Math.ceil(expandedRows.length/PAGE_SIZE),p+1))}>→</button>}</div>}
 </div>
 {selected&&viewMode==='split'&&<div className="split-pane"><AlertDrawer inline alert={selected} tab={drawerTab} setTab={setDrawerTab} close={()=>setSelected(null)} timeline={timeline} status={status[selected.alert_id]||'New'} setStatus={v=>setStatus(prev=>{const next={...prev,[selected.alert_id]:v};localStorage.setItem('siem-triage-status',JSON.stringify(next));return next})}/></div>}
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
 </div>)}</div>
}