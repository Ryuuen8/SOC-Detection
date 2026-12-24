import {useEffect,useMemo,useRef,useState} from 'react'

export default function CommandPalette({go,setRange,refreshData,alerts=[],rules=[]}){
 const [open,setOpen]=useState(false)
 const [query,setQuery]=useState('')
 const [focused,setFocused]=useState(-1)
 const inputRef=useRef(null)
 const sections=useMemo(()=>{
  const hosts=[...new Set(alerts.map(a=>a.host_name||a.host?.name).filter(Boolean))].slice(0,8)
  const tools=[...new Set(alerts.map(a=>a.detected_tool).filter(Boolean))].slice(0,8)
  const ruleItems=(rules||[]).slice(0,40)
  return [
   {key:'nav',title:'Navigate',items:[
    {label:'Overview',path:'/'},{label:'Alerts',path:'/alerts'},{label:'Events',path:'/events'},
    {label:'Kill Chains',path:'/kill-chains'},{label:'IOC Pivot',path:'/ioc'},{label:'Agents',path:'/agents'},
    {label:'Detection Rules',path:'/rules'},{label:'Data Sources',path:'/sources'},
   ]},
   {key:'jump',title:'Jump to',items:[
    ...ruleItems.map(r=>({label:`#${r.rule_id} · ${r.name}`,sub:'Detection rule',path:`/alerts?rule=${r.rule_id}`})),
    ...hosts.map(h=>({label:h,sub:'Host',path:`/alerts?host=${encodeURIComponent(h)}`})),
    ...tools.map(t=>({label:t,sub:'Attributed tool',path:`/alerts?tool=${encodeURIComponent(t)}`})),
   ]},
   {key:'time',title:'Time range',items:[
    {label:'Last 15 minutes',range:'15m'},{label:'Last hour',range:'1h'},{label:'Last 24 hours',range:'24h'},{label:'Last 7 days',range:'7d'},
   ]},
   {key:'actions',title:'Actions',items:[{label:'Refresh data now',action:'refresh'}]},
  ]
 },[alerts,rules])
 const flat=useMemo(()=>sections.reduce((acc,s)=>{s.items.forEach(it=>acc.push({...it,section:s.key}));return acc},[]),[sections])
 const filtered=query?flat.filter(it=>`${it.label} ${it.sub||''} ${it.range||''}`.toLowerCase().includes(query.toLowerCase())):flat
 const openPalette=()=>{setQuery('');setFocused(-1);setOpen(true)}
 const close=()=>{setOpen(false)}
 const execute=item=>{
  close()
  if(item.action==='refresh'){refreshData();return}
  if(item.range!==undefined){setRange(item.range);return}
  if(item.path!==undefined){go(item.path);return}
 }
 useEffect(()=>{
  const onKey=event=>{
   if(event.key==='k'&&(event.metaKey||event.ctrlKey)){event.preventDefault();openPalette();return}
   if(!open)return
   if(event.key==='Escape'){event.preventDefault();close();return}
   if(event.key==='ArrowDown'&&filtered.length){event.preventDefault();setFocused(p=>(p+1)%filtered.length);return}
   if(event.key==='ArrowUp'&&filtered.length){event.preventDefault();setFocused(p=>(p-1+filtered.length)%filtered.length);return}
   if(event.key==='Enter'&&filtered[focused]){event.preventDefault();execute(filtered[focused])}
  }
  window.addEventListener('keydown',onKey)
  return()=>window.removeEventListener('keydown',onKey)
 },[open,filtered,focused,go,setRange,refreshData])
 return <>{open&&(<div className="command-palette-layer" onClick={close}><div className="command-palette" role="dialog" aria-modal="true" aria-label="Command palette" onClick={e=>e.stopPropagation()}>
   <div className="cp-head"><span>⌘ K</span><input ref={inputRef} autoFocus placeholder="Navigate, jump to a rule, host, tool…" value={query} onChange={e=>{setQuery(e.target.value);setFocused(-1)}}/>
   </div>
   <div className="cp-sections">
    {filtered.length===0?<div className="cp-empty">No matches</div>:sections.map(section=>{
     const items=filtered.filter(it=>it.section===section.key)
     if(!items.length)return null
     return <div className="cp-section" key={section.key}><div className="cp-section-title">{section.title}</div>{items.map(it=>{const index=filtered.indexOf(it);return <button key={it.label+it.sub} className={`cp-item${index===focused?' selected':''}`} onMouseEnter={()=>setFocused(index)} onClick={()=>execute(it)}>{it.label}{it.sub&&<span className="cp-hint">{it.sub}</span>}{(it.range||it.path)&&<span className="mono">{it.range||it.path}</span>}</button>})}</div>
    })}
   </div>
   </div></div>)}</>}