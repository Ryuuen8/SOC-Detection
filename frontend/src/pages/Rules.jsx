import {useEffect,useMemo,useState} from 'react'
import Pagination from '../components/Pagination.jsx'
import {TACTICS,severityName} from '../constants/mitre.js'

export default function RulesPage({rules=[]}){
 const[q,setQ]=useState('')
 const[page,setPage]=useState(1)
 const filtered=useMemo(()=>rules.filter(rule=>JSON.stringify(rule).toLowerCase().includes(q.toLowerCase())),[rules,q])
 const all=useMemo(()=>{
  const mapped=TACTICS.flatMap(tactic=>filtered.filter(rule=>rule.mitre_tactic===tactic.name).map(rule=>({t:tactic,r:rule})))
  const extras=filtered.filter(rule=>!TACTICS.some(tactic=>tactic.name===rule.mitre_tactic)).map(rule=>({t:{name:rule.mitre_tactic||'Unmapped tactic',id:'—'},r:rule}))
  return [...mapped,...extras]
 },[filtered])
 const pageItems=useMemo(()=>all.slice((page-1)*100,page*100),[all,page])
 const groups=useMemo(()=>{
  const grouped=new Map()
  pageItems.forEach(item=>{const key=item.t.id;const entry=grouped.get(key)||{t:item.t,list:[]};entry.list.push(item.r);grouped.set(key,entry)})
  return Array.from(grouped.values())
 },[pageItems])
 useEffect(()=>setPage(1),[q])
 return <><div className="filters"><input value={q} onChange={event=>setQ(event.target.value)} placeholder="Search rules, tactics, IDs…"/><span className="tag">{rules.length} loaded</span></div>{groups.map(({t,list})=><section className="panel rule-group" key={t.id}><div className="section-head"><div><h2>{t.name} <code>{t.id}</code></h2><p>{list.length} rules on this page</p></div></div>{list.map(rule=><div className="rule-row" key={rule.rule_id}><code>Rule {rule.rule_id}</code><div><b>{rule.name}</b><small>{rule.description}</small></div><span className={`severity ${severityName(rule.severity||2).toLowerCase()}`}>{severityName(rule.severity||2)}</span><span className="mono">{rule.mitre_technique}</span></div>)}</section>)}{!all.length&&<div className="empty">No rules match the search</div>}<Pagination page={page} pageSize={100} total={all.length} onPage={setPage}/></>
}
