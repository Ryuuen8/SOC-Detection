import {useCallback,useEffect,useMemo,useRef,useState} from 'react'
import {getIpIntel,getAgents,getUebaTopRisk} from '../api/client.js'
import {TACTICS,matchTactic} from '../constants/mitre.js'
import useVisibilityInterval from '../hooks/useVisibilityInterval.js'

const host=a=>a.host_name||a.host?.name||'—'
const src=a=>a.source_ip||a.source?.ip||'—'
const sev=a=>typeof a.severity==='number'?(a.severity>=15?'CRITICAL':a.severity>=11?'HIGH':a.severity>=7?'MEDIUM':a.severity>=4?'LOW':'INFO'):String(a.severity||'INFO').toUpperCase()
const fmt=t=>t?new Date(t).toLocaleString():'—'
const cleanTool=t=>{const s=String(t||'unknown/native-shell');const raw=s.replace(/\s*\(.*?\)\s*/g,' ').trim();const name=raw.split(/[\s/_-]+/).filter(Boolean).map(part=>/[A-Z]/.test(part.slice(1))?part:part.charAt(0).toUpperCase()+part.slice(1)).join(' ')||'Unknown';return {name,unconfirmed:/\bunconfirmed\b/i.test(s)}}
const RANGE_MS={'15m':15*60000,'1h':3600000,'24h':86400000,'7d':604800000}
const ipParts=ip=>ip?.split('.').map(Number)
const internalIp=ip=>{const p=ipParts(ip);return !!(p?.length===4&&(p[0]===10||p[0]===192&&p[1]===168||p[0]===172&&p[1]>=16&&p[1]<=31))}

export default function Overview({alerts=[],rules=[],range='24h',go}){
 const [intel,setIntel]=useState({}),[agents,setAgents]=useState([]),[uebaRisk,setUebaRisk]=useState({users:[],hosts:[]}),[intelBusy,setIntelBusy]=useState(false)
 const mounted=useRef(true)
 useEffect(()=>{mounted.current=true;return()=>{mounted.current=false}},[])
 const summary=useMemo(()=>alerts.reduce((counts,alert)=>{const severity=sev(alert);if(alert.rule_id==='9001')counts.critical++;if(severity==='HIGH')counts.high++;if(severity==='MEDIUM')counts.medium++;return counts},{critical:0,high:0,medium:0}),[alerts])
 const {critical,high,medium}=summary
 const toolCounts=useMemo(()=>alerts.reduce((m,a)=>{const t=a.detected_tool||'unknown/native-shell';m[t]=(m[t]||0)+1;return m},{}),[alerts])
 const topTool=useMemo(()=>Object.entries(toolCounts).sort((a,b)=>b[1]-a[1])[0],[toolCounts])
 const {name:toolName,unconfirmed}=cleanTool(topTool?.[0])

 useEffect(()=>{const topIps=[...new Set(alerts.map(src).filter(Boolean))];let live=true;setIntelBusy(true);Promise.all(topIps.slice(0,5).map(ip=>internalIp(ip)?Promise.resolve([ip,{scope:'internal'}]):getIpIntel(ip).then(v=>[ip,v]).catch(()=>[ip,null]))).then(rows=>{if(live)setIntel(Object.fromEntries(rows.filter(([,v])=>v)));setIntelBusy(false)});return()=>{live=false}},[alerts])

 useEffect(()=>{let live=true;getAgents({limit:200}).then(r=>{if(live)setAgents(Array.isArray(r)?r:r.items||[])}).catch(()=>{});return()=>{live=false}},[])
 const loadUebaRisk=useCallback(()=>getUebaTopRisk().then(value=>{if(mounted.current)setUebaRisk(value||{users:[],hosts:[]})}).catch(()=>{}),[])
 useEffect(()=>{loadUebaRisk()},[loadUebaRisk])
 useVisibilityInterval(loadUebaRisk,30000)

 const agentStatus=useMemo(()=>new Map(agents.map(a=>[a.hostname||a.name,a.status||'unknown'])),[agents])
 const topIps=useMemo(()=>{const m={};alerts.forEach(a=>{const s=src(a);if(s==='—')return;m[s]=(m[s]||0)+1});return Object.entries(m).sort((a,b)=>b[1]-a[1]).slice(0,5)},[alerts])
 const topHosts=useMemo(()=>{const m={};alerts.forEach(a=>{const h=host(a);if(h==='—')return;m[h]=(m[h]||0)+1});return Object.entries(m).sort((a,b)=>b[1]-a[1]).slice(0,5)},[alerts])
 const hostRisk=useMemo(()=>new Map((uebaRisk.hosts||[]).map(entity=>[entity.entity_id,entity.risk_score])),[uebaRisk])
 const topRiskUsers=uebaRisk.users||[]

 const BUCKETS=12
 const spanMs=useMemo(()=>range==='All'?(alerts.length?Math.max(0,Date.now()-alerts.reduce((oldest,alert)=>Math.min(oldest,new Date(alert.timestamp).getTime()),Infinity)):RANGE_MS['24h']):(RANGE_MS[range]||RANGE_MS['24h']),[alerts,range])
 const chartNow=useMemo(()=>Date.now(),[alerts,range])
 const bucketMs=Math.max(1,spanMs/BUCKETS),now=chartNow
 const buckets=useMemo(()=>{
  const values=Array.from({length:BUCKETS},()=>({critical:0,high:0,medium:0,low:0,first:null,last:null}))
  alerts.forEach(alert=>{const time=new Date(alert.timestamp).getTime(),age=chartNow-time;if(age<0||age>spanMs)return;const index=Math.min(BUCKETS-1,Math.floor(age/bucketMs));const bucket=values[BUCKETS-1-index];if(bucket.first===null||time<bucket.first)bucket.first=time;if(bucket.last===null||time>bucket.last)bucket.last=time;const severity=sev(alert).toLowerCase();if(severity in bucket)bucket[severity]++})
  return values
 },[alerts,bucketMs,chartNow,spanMs])
 const maxTotal=useMemo(()=>Math.max(1,...buckets.map(bucket=>bucket.critical+bucket.high+bucket.medium+bucket.low)),[buckets])
 const segColor={critical:'#fecaca',high:'#fed7aa',medium:'#fef3c7',low:'#dbeafe'}
 const bucketLabel=i=>{if(i===BUCKETS-1)return 'now';const ms=Math.max(0,(BUCKETS-i)*bucketMs);if(spanMs<=RANGE_MS['15m']){const m=Math.round(ms/60000);return `${m}m`}if(spanMs<=RANGE_MS['1h']){if(ms>=3600000)return `${Math.round(ms/3600000)}h`;return `${Math.round(ms/60000)}m`}if(spanMs<=RANGE_MS['24h'])return `${Math.round(ms/3600000)}h`;return ms>=86400000?`${Math.round(ms/86400000)}d`:`${Math.round(ms/3600000)}h`}
 const bucketRange=i=>{const start=new Date(now-(BUCKETS-i)*bucketMs);const end=new Date(now-(BUCKETS-i-1)*bucketMs);const options=spanMs>RANGE_MS['24h']?{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}:{hour:'2-digit',minute:'2-digit'};return `${start.toLocaleString([] ,options)} – ${end.toLocaleString([] ,options)}`}

 const tacticRows=useMemo(()=>TACTICS.map(t=>{let count=0,rc=0;alerts.forEach(a=>{if(a.mitre_tactic_id===t.id||matchTactic(a.mitre_tactic,t.name))count++});rules.forEach(r=>{if(r.mitre_tactic_id===t.id||matchTactic(r.mitre_tactic,t.name))rc++});return {t,count,rc}}),[alerts,rules])
 const blend=(a,b,t)=>`#${[1,3,5].map(i=>Math.round(parseInt(a.slice(i,i+2),16)*(1-t)+parseInt(b.slice(i,i+2),16)*t).toString(16).padStart(2,'0')).join('')}`
 const heat=count=>{if(!count)return {backgroundColor:'#F8FAFC',borderColor:'#E2E8F0'};const t=Math.min(1,count<=10?count/10*.5:.5+(Math.min(count,50)-10)/40*.5);return {backgroundColor:count<=10?blend('#F8FAFC','#FEF3C7',t*2):blend('#FEF3C7','#FEE2E2',(t-.5)*2),borderColor:count<=10?blend('#E2E8F0','#FCD34D',t*2):blend('#FCD34D','#FCA5A5',(t-.5)*2)}}

 return <section className="overview-page"><div className="kpis"><Kpi label="CRITICAL KILL CHAINS" value={critical} meta="Rule 9001 · cross-tactic" tone="red"/><Kpi label="ACTIVE ALERTS" value={alerts.length} meta={`${high} high · ${medium} medium`} tone="orange"/><Kpi label="TOP OFFENSIVE TOOL" value={toolName} meta={unconfirmed?'Unconfirmed UA':`${topTool?.[1]||0} attributed alerts`} metaPill={unconfirmed} tone="indigo"/><Kpi label="ENGINE COVERAGE" value="13 tactics" meta="Rules 1001–8604 + 9001" tone="green"/></div>
 <div className="overview-grid"><section className="panel"><div className="section-head"><div><h2>Alert activity</h2><p>Severity distribution · recent detections</p></div><span className="muted">Last {range==='All'?'All time':range}</span></div><div className="chart">{buckets.map((b,i)=>{const total=b.critical+b.high+b.medium+b.low;let bottom=0;const barHeight=total?Math.max(3,Math.sqrt(total)/Math.sqrt(maxTotal)*100):0;const segs=[{k:'critical',v:b.critical},{k:'high',v:b.high},{k:'medium',v:b.medium},{k:'low',v:b.low}].filter(x=>x.v>0).map(x=>{const h=Math.max(2,barHeight*x.v/total);const btm=bottom;bottom+=h;return <div key={x.k} className="bar-seg" style={{background:segColor[x.k],height:`${h}%`,bottom:`${btm}%`}}/>});const title=`${total} alerts · Critical ${b.critical} · High ${b.high} · Medium ${b.medium} · Low ${b.low} · ${bucketRange(i)}`;return <div key={i} className="bar-col" title={title} aria-label={title}><div className="bar-frame">{segs}</div><small style={{display:i%2===0||i===BUCKETS-1?'block':'none',fontSize:'8px',color:'#64748b',marginTop:4}}>{bucketLabel(i)}</small></div>})}<div className="chart-legend">{Object.entries(segColor).map(([k,c])=><span key={k} style={{display:'inline-flex',alignItems:'center',gap:4,fontSize:'8px',marginRight:10,color:'#475569'}}><span style={{width:8,height:8,borderRadius:2,background:c,display:'inline-block'}}/>{k[0].toUpperCase()+k.slice(1)}</span>)}</div></div></section><section className="panel"><div className="section-head"><div><h2>Detection engine</h2><p>Active rules by severity</p></div><button className="text-button" onClick={()=>go('/rules')}>View rules →</button></div><div className="mini-stat"><b>{rules.length||'—'}</b><span>loaded rules</span><b>{new Set(alerts.map(a=>a.mitre_tactic).filter(Boolean)).size}</b><span>tactics observed</span></div><div className="kill-note"><strong>Rule 9001</strong><span>Escalates alerts across 2+ distinct tactics within 30 minutes.</span></div>{(topIps.length>0||topHosts.length>0||topRiskUsers.length>0)&&<div className="top-entities"><div className="entity-list"><div className="entity-head"><small>Top source IPs</small>{intelBusy&&<span style={{fontSize:'8px',color:'#64748b',marginLeft:6}}>loading stage-1 reputation…</span>}</div>{topIps.map(([ip,count])=>{const d=intel[ip];const isIoc=d&&d.is_ioc;const isInternal=d&&d.scope==='internal'||internalIp(ip);let pill,label;if(isIoc){pill='malicious';label='MALICIOUS IOC'}else if(isInternal){pill='internal';label='INTERNAL'}else{pill='external';label='EXTERNAL'}return <button key={ip} type="button" className="entity-row" onClick={()=>go(`/ioc?q=${encodeURIComponent(ip)}`)}><span className="entity-main"><span className={`rep-pill ${pill}`}>{label}</span><span className="entity-mono">{ip}</span></span><span className="entity-count">{count}</span></button>})}</div><div className="entity-list"><div className="entity-head"><small>Top targeted hosts</small></div>{topHosts.map(([h,count])=>{const st=agentStatus.get(h);const active=st==='active';const statusLabel=st==='active'?'Active':st?'Disconnected':'Unknown';const risk=hostRisk.get(h);return <button key={h} type="button" className="entity-row" onClick={()=>go(`/alerts?host=${encodeURIComponent(h)}`)}><span className="entity-main"><span className={`status-dot ${active?'active':st?'disconnected':'unknown'}`}></span><span className="entity-mono">{h}</span>{risk>0&&<span className={`ueba-risk-pill ${risk>=70?'high':risk>=35?'medium':'low'}`}>RISK {risk}</span>}</span><span className="entity-count">{count} · {statusLabel}</span></button>})}</div><div className="entity-list"><div className="entity-head"><small>Top UEBA-risk users</small></div>{topRiskUsers.slice(0,5).map(entity=><button key={entity.entity_id} type="button" className="entity-row" onClick={()=>go(`/alerts?user=${encodeURIComponent(entity.entity_id)}`)}><span className="entity-main"><span className="entity-mono">{entity.entity_id}</span><span className={`ueba-risk-pill ${entity.risk_score>=70?'high':entity.risk_score>=35?'medium':'low'}`}>RISK {entity.risk_score}</span></span><span className="entity-count">{entity.baseline_status}</span></button>)}</div></div>}</section></div>
 <section className="panel matrix-panel"><div className="section-head"><div><h2>MITRE ATT&amp;CK coverage</h2><p>Enterprise tactics in attack progression order · select to triage</p></div><span className="tag green-tag">13 TACTICS</span></div><div className="matrix-72">{[...tacticRows.map(({t,count,rc})=><button key={t.id} className={`tactic-72 ${count?'has-alert':''}`} style={heat(count)} onClick={()=>go(`/alerts?tactic=${encodeURIComponent(t.name)}`)}><small>{t.id}</small><b>{t.name}</b><span>{count} alerts</span><i>{rc} active rules</i></button>),<button key="rule-9001" className="tile-9001" onClick={()=>go('/alerts?rule=9001')}>
<div style={{display:'flex',justifyContent:'space-between',alignItems:'flex-start'}}><div><strong>Rule 9001 Kill-Chain Escalation</strong><span>Cross-tactic escalations · tap to triage</span></div><span className="tag green-tag" style={{fontSize:'8px'}}>{critical} open</span></div></button>]}</div></section></section>
}

function Kpi({label,value,meta,metaPill=false,tone}){return <div className={`kpi ${tone}`}><div>{label}</div><strong>{value}</strong><span className={metaPill?'kpi-meta-pill':''}>{meta}</span></div>}