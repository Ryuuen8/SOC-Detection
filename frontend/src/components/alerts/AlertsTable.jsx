
const host=a=>a.host_name||a.host?.name||'—'
const src=a=>a.source_ip||a.source?.ip||'—'
const user=a=>a.user_name||a.user?.name||'—'
const sev=a=>typeof a.severity==='number'?(a.severity>=15?'CRITICAL':a.severity>=11?'HIGH':a.severity>=7?'MEDIUM':a.severity>=4?'LOW':'INFO'):String(a.severity||'INFO').toUpperCase()
const fmt=t=>t?new Date(t).toLocaleString():'—'

export function Severity({value}){return <span className={`severity ${value.toLowerCase()}`}>{value}</span>}
function RuleName(a){const parts=[];if(a.rule_name)parts.push(a.rule_name);if(a.mitre_technique)parts.push(a.mitre_technique);return parts.join(' · ')||'—'}

export function ValueBadge({value,kind,onOpen}){
 const empty=value===''||value==='—'||value==null
 return <span className={empty?'pivot-badge':'pivot-badge clickable'} title={empty?'No value recorded':`Pivot actions for ${kind}: ${value}`} onClick={empty?undefined:(e)=>{e.stopPropagation();const r=e.currentTarget.getBoundingClientRect();onOpen(kind,value,r)}}>{value||'—'}</span>
}

export default function AlertTable({rows=[],onSelect,selected=[],setSelected,density='comfortable',focused=-1,rowRefs,expandedBursts,onParentToggle,onPivotOpen}){
 return <div className="table-wrap"><table className={density}><thead><tr><th style={{width:44}}>Select</th><th>SEVERITY</th><th style={{minWidth:170}}>RULE</th><th style={{minWidth:140}}>CLIENT / TOOL</th><th style={{minWidth:160}}>MITRE TACTIC / TECHNIQUE</th><th className="mono" style={{minWidth:140}}>HOST</th><th className="mono" style={{minWidth:130}}>SOURCE IP</th><th>USER</th><th>TRIAGE</th><th className="mono" style={{minWidth:150}}>TIME</th></tr></thead><tbody>
 {rows.map((a,i)=>{
  const burst=a.burst,rowFocused=i===focused,rowIds=burst?(a.burstItems||[]).map(item=>item.alert_id):[a.alert_id||`burst-${i}`]
  const rowSelected=rowIds.length>0&&rowIds.every(id=>selected.includes(id))
  const classes=[rowFocused?'focused':'',burst?'burst-parent':a.burstChild?'burst-child':'',a.rule_id==='9001'?'kill-row':String(a.rule_id)==='9101'?'sensor-health-row':''].filter(Boolean).join(' ')
  return <tr key={a.alert_id||`burst-${i}`} className={classes} onClick={()=>{
   if(burst){onParentToggle&&onParentToggle(a);return}
   onSelect(a)
  }} ref={element=>{if(element)rowRefs?.current.set(i,element);else rowRefs?.current.delete(i)}} aria-expanded={burst?expandedBursts?.has(a.burstKey):undefined} onMouseDown={e=>{if(e.target.closest('input[type=checkbox]')||e.target.closest('.pivot-badge'))e.stopPropagation()}}>
   <td onClick={e=>e.stopPropagation()}><input aria-label={`Select ${burst?`${a.burstCount} alerts grouped by `:''}${a.alert_id||i}`} type="checkbox" checked={rowSelected} onChange={e=>setSelected(e.target.checked?[...new Set([...selected,...rowIds])]:selected.filter(id=>!rowIds.includes(id)))} onMouseDown={e=>e.stopPropagation()}/></td>
   <td><Severity value={sev(a)}/>{burst&&<span className="burst-count" style={{display:'block',fontSize:'9px',marginTop:'2px',color:'#2563eb'}}>×{a.burstCount} events · {fmt(a.burstFirst||a.timestamp)} → {fmt(a.burstLast||a.timestamp)}</span>}</td>
   <td><div style={{display:'flex',flexDirection:'column',gap:2}}><code className="rule-code">#{a.rule_id}</code><b className="rule-name" style={{display:'-webkit-box',maxWidth:'230px',overflow:'hidden'}}><span style={{WebkitLineClamp:1,WebkitBoxOrient:'vertical',overflow:'hidden',display:'-webkit-box'}}>{RuleName(a)}</span></b>{a.rule_id==='9001'&&<span className="kill-badge" style={{marginTop:2,display:'inline-block'}}>KILL CHAIN</span>}{burst&&<span className="burst-expand-hint">{expandedBursts?.has(a.burstKey)?'▾ Collapse burst':'▸ Expand burst'}</span>}{a.repeat_count>1&&<span className="repeat-badge">×{a.repeat_count}</span>}</div></td>
   <td><ValueBadge value={a.detected_tool} kind="detected_tool" onOpen={onPivotOpen}/></td>
   <td><span style={{display:'block',fontSize:'11px',color:'#334155'}}>{a.mitre_tactic}</span><small className="subline mono">{a.mitre_technique}{a.mitre_techniques?.length?` · ${a.mitre_techniques.join(', ')}`:''}</small></td>
   <td className="mono"><ValueBadge value={host(a)} kind="host.name" onOpen={onPivotOpen}/></td>
   <td className="mono"><ValueBadge value={src(a)} kind="source.ip" onOpen={onPivotOpen}/></td>
   <td><ValueBadge value={user(a)} kind="user.name" onOpen={onPivotOpen}/></td>
   <td><span className="tag" style={{fontSize:'9px'}}>{(a.triage_status||'new').replace('_',' ')}</span><small className="subline">{a.assigned_to||'Unassigned'}</small></td>
   <td className="mono">{fmt(a.timestamp)}</td>
  </tr>
 })}
 {!rows.length&&<tr><td colSpan={10}><div className="empty">No alerts match these filters.</div></td></tr>}
 </tbody></table></div>
}