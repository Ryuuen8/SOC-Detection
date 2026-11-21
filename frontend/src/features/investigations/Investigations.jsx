import { useEffect, useState } from 'react'
import { getAlerts } from '../../shared/api/client.js'
import { useApiKey } from '../../shared/api/ApiKeyContext.jsx'

export default function Investigations() {
  const { apiKey } = useApiKey()
  const [alerts, setAlerts] = useState([])
  const [error, setError] = useState('')
  useEffect(() => {
    if (!apiKey) {
      setAlerts([])
      setError('Save an analyst API key in the top bar to load triage candidates')
      return
    }
    setError('')
    getAlerts(10).then(setAlerts).catch((reason) => setError(reason.message))
  }, [apiKey])
  return <main className="workspace-page">
    <div className="eyebrow"><span className="eyebrow-dot" /> CASE WORK</div>
    <div className="page-heading"><div><h1>Investigations</h1><p>Start from an alert that needs follow-up.</p></div></div>
    <div className="inline-notice">Investigation records, assignment, and case notes are not implemented in the backend yet. Recent alerts are shown here as triage starting points.</div>
    {error && <div className="panel empty-state"><strong>Could not load alerts</strong><span>{error}</span></div>}
    {!error && alerts.length === 0 && <div className="panel empty-state"><strong>No alerts to investigate</strong><span>New detections will be listed here as starting points.</span></div>}
    {alerts.length > 0 && <section className="panel investigation-list"><div className="panel-heading"><div><h2>Recent triage candidates</h2><p>Latest alerts from the alert API</p></div><span className="panel-count">{alerts.length} ALERTS</span></div>{alerts.map((alert) => <article className="investigation-row" key={alert.alert_id}><span className={`severity-mark severity-mark--${alert.severity >= 13 ? 'critical' : alert.severity >= 10 ? 'high' : alert.severity >= 7 ? 'medium' : 'low'}`} /><div className="alert-copy"><strong>{alert.rule_name}</strong><span>{alert.source_ip || 'Unknown source'} → {alert.host_name || 'Unknown host'} · {alert.mitre_technique}</span></div><span className="investigation-severity">SEV {alert.severity}</span></article>)}</section>}
  </main>
}
