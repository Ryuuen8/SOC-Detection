import {useEffect,useState} from 'react'
import {Severity} from '../components/alerts/AlertsTable.jsx'
import Pagination from '../components/Pagination.jsx'

const host=a=>a.host_name||a.host?.name||'—'
const src=a=>a.source_ip||a.source?.ip||'—'
function Empty({text}){return <div className="empty">{text}</div>}
function collapseRepeatedAlerts(rows,showAll){if(showAll)return rows;const groups=new Map();for(const a of rows){const entity=host(a)!=='—'||src(a)!=='—'?`${host(a)}|${src(a)}`:a.alert_id;const bucket=Math.floor(new Date(a.timestamp).getTime()/900000);const key=`${a.rule_id}|${entity}|${bucket}`;const current=groups.get(key);if(current)current.repeat_count=(current.repeat_count||1)+1;else groups.set(key,{...a,repeat_count:1})}return Array.from(groups.values())}

export default function KillChains({alerts,onSelect}){
 const rows=collapseRepeatedAlerts(alerts.filter(a=>a.rule_id==='9001'),false)
 const grouped=rows.reduce((m,a)=>{const k=host(a)+' · '+src(a);(m[k]??=[]).push(a);return m},[])
 const groups=Object.entries(grouped)
 const[page,setPage]=useState(1)
 const pageGroups=groups.slice((page-1)*100,page*100)
 useEffect(()=>setPage(1),[rows.length])
 return <><div className="callout"><b>Rule 9001 · Cross-Tactic Escalation</b><span>Critical when a source IP or host triggers detections across 2 or more distinct tactics within 30 minutes.</span></div>{pageGroups.map(([k,items])=><section className="panel chain-panel" key={k}><div className="section-head"><h2>{k}</h2><Severity value="CRITICAL"/></div><div className="chain-steps">{items.flatMap(a=>(a.mitre_techniques?.length?a.mitre_techniques:[a.mitre_tactic]).map((t,i)=><button className="chain-step" key={`${i}-${a.alert_id}`} onClick={()=>onSelect(a)}><small>{i+1} · {a.detected_tool}</small><b>{t}</b><span>Rule {a.rule_id}</span></button>))}</div><p className="muted">{items[0]?.description}</p></section>)}{!groups.length&&<Empty text="No Rule 9001 escalations in the current alert set"/>}<Pagination page={page} pageSize={100} total={groups.length} onPage={setPage}/></>}