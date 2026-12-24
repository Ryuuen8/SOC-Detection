import {useCallback,useEffect,useState} from 'react'
import {approveSoarRun,getSoarPlaybooks,getSoarRuns,rejectSoarRun} from '../api/client.js'
import {useAuth} from '../auth/AuthContext.jsx'
import useVisibilityInterval from '../hooks/useVisibilityInterval.js'

const fmt=value=>value?new Date(value).toLocaleString():'—'

export default function PlaybooksPage(){
 const {identity}=useAuth()
 const permissions=identity?.permissions||[]
 const canApprove=permissions.includes('soc:admin'),canReject=permissions.includes('soc:write')
 const[playbooks,setPlaybooks]=useState([]),[runs,setRuns]=useState([]),[status,setStatus]=useState(''),[error,setError]=useState(''),[busy,setBusy]=useState('')
 const refresh=useCallback(async()=>{try{const[loaded,runsLoaded]=await Promise.all([getSoarPlaybooks(),getSoarRuns({limit:200})]);setPlaybooks(loaded||[]);setRuns(runsLoaded||[]);setError('')}catch(reason){setError(reason.detail||reason.message||'Unable to load SOAR playbooks and runs.')}},[])
 useEffect(()=>{refresh()},[refresh])
 useVisibilityInterval(refresh,5000)
 const act=async(runId,action)=>{setBusy(runId);setError('');try{if(action==='approve')await approveSoarRun(runId);else await rejectSoarRun(runId,'Rejected from the Playbooks workbench');await refresh()}catch(reason){setError(reason.detail||reason.message||`Unable to ${action} this playbook run.`)}finally{setBusy('')}}
 const visibleRuns=runs.filter(run=>!status||run.status===status)
 return <div className="playbooks-page">
  <section className="panel">
   <div className="section-head"><div><h2>YAML Playbooks</h2><p>Deterministic alert workflows with audited execution and approval gates.</p></div><span className="tag">{playbooks.length} loaded</span></div>
   {error&&<div className="agent-error" role="alert">{error}</div>}
   <div className="playbook-grid">{playbooks.map(playbook=><article className="playbook-card" key={playbook.id}>
    <div className="playbook-card-head"><div><h3>{playbook.name}</h3><code>{playbook.id}</code></div><span className={`tag ${playbook.mode==='approval'?'amber-tag':''}`}>{playbook.mode}</span></div>
    <p>{playbook.description}</p><div className="playbook-trigger"><b>Trigger</b><code>{JSON.stringify(playbook.trigger)}</code></div>
    <ol className="playbook-steps">{playbook.steps.map((step,index)=><li key={step.id}><span>{index+1}</span><div><b>{step.description||step.id}</b><small>{step.action}</small></div></li>)}</ol>
   </article>)}</div>
  </section>
  <section className="panel">
   <div className="section-head"><div><h2>Playbook Runs and Approvals</h2><p>{runs.filter(run=>run.status==='pending_approval').length} awaiting approval</p></div><select aria-label="Filter runs by status" value={status} onChange={event=>setStatus(event.target.value)}><option value="">All statuses</option>{['pending_approval','running','completed','failed','skipped','rejected'].map(value=><option key={value} value={value}>{value.replaceAll('_',' ')}</option>)}</select></div>
   <div className="table-wrap"><table className="comfortable"><thead><tr><th>Playbook</th><th>Alert</th><th>Status</th><th>Mode</th><th>Started</th><th>Actions / Log</th></tr></thead><tbody>
    {visibleRuns.map(run=><tr key={run.run_id}><td><b>{run.playbook_name}</b><small className="run-id">{run.run_id}</small></td><td><code>{run.alert_id}</code></td><td><span className={`tag ${run.status==='failed'?'red-tag':run.status==='pending_approval'?'amber-tag':''}`}>{run.status}</span></td><td>{run.mode}</td><td>{fmt(run.created_at)}</td><td>
     {run.status==='pending_approval'&&<div className="run-actions">{canApprove&&<button className="button primary" disabled={busy===run.run_id} onClick={()=>act(run.run_id,'approve')}>{busy===run.run_id?'Working…':'Approve & Execute'}</button>}{canReject&&<button className="button secondary" disabled={busy===run.run_id} onClick={()=>act(run.run_id,'reject')}>Reject</button>}</div>}
     <details className="run-log"><summary>Step-by-step log ({run.steps_log?.length||0})</summary><ol>{(run.steps_log||[]).map((step,index)=><li key={`${step.step}-${index}`}><b>{step.step}</b> · {step.action} · <strong>{step.status}</strong><time>{fmt(step.timestamp)}</time><pre>{JSON.stringify(step.output||{},null,2)}</pre></li>)}</ol></details>
    </td></tr>)}
    {!visibleRuns.length&&<tr><td colSpan="6" className="empty">No playbook runs match this filter.</td></tr>}
   </tbody></table></div>
  </section>
 </div>
}
