import { useEffect, useState } from 'react'
import StatusBadge from '../../shared/components/StatusBadge.jsx'
import { getAlerts, getHealth, getRules } from '../../shared/api/client.js'
import { useApiKey } from '../../shared/api/ApiKeyContext.jsx'

function severityName(value) {
  if (value >= 13) return 'critical'
  if (value >= 10) return 'high'
  if (value >= 7) return 'medium'
  return 'low'
}

function relativeTime(value) {
  const date = new Date(value)
  if (Number.isNaN(date.valueOf())) return 'time unavailable'
  const minutes = Math.max(0, Math.floor((Date.now() - date.valueOf()) / 60000))
  if (minutes < 1) return 'just now'
  if (minutes < 60) return `${minutes} min ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} hr ago`
  return `${Math.floor(hours / 24)} days ago`
}

export default function Dashboard() {
  const { apiKey } = useApiKey()
  const [apiState, setApiState] = useState('connecting')
  const [alerts, setAlerts] = useState([])
  const [rules, setRules] = useState([])
  const [loadError, setLoadError] = useState('')

  useEffect(() => {
    let active = true
    getHealth()
      .then((health) => { if (active) setApiState(health.status === 'ok' ? 'connected' : 'offline') })
      .catch(() => { if (active) setApiState('offline') })
    if (!apiKey) {
      setAlerts([])
      setRules([])
      setLoadError('Save an analyst API key in the top bar to load live alerts and rules.')
      return () => { active = false }
    }
    setLoadError('')
    Promise.all([getAlerts(5), getRules()])
      .then(([alertData, ruleData]) => {
        if (!active) return
        setAlerts(alertData)
        setRules(ruleData)
      })
      .catch((error) => { if (active) setLoadError(error.message) })
    return () => { active = false }
  }, [apiKey])

  const openAlerts = () => { window.location.hash = 'alerts' }
  const openDetections = () => { window.location.hash = 'detections' }
  const highest = alerts.reduce((top, item) => Math.max(top, item.severity || 0), 0)
  const reconRules = rules.filter((rule) => String(rule.rule_id).startsWith('2'))
  const previewRules = [...reconRules.slice(0, 2), ...rules.filter((rule) => !String(rule.rule_id).startsWith('2')).slice(0, 2)]

  return (
    <main className="dashboard">
      <div className="eyebrow"><span className="eyebrow-dot" /> SECURITY OPERATIONS</div>
      <div className="page-heading">
        <div><h1>Security overview</h1><p>Live alert and detection status for this workspace.</p></div>
        <StatusBadge tone={apiState === 'connected' ? 'good' : apiState === 'offline' ? 'bad' : 'neutral'}>
          <span className="badge-dot" /> API {apiState}
        </StatusBadge>
      </div>
      {loadError && <div className="inline-notice inline-notice--warning">Backend data is unavailable: {loadError}. Start the backend to load live alerts and rules.</div>}

      <section className="metrics" aria-label="Security overview">
        <article className="metric-card metric-card--alert"><div className="metric-label">Recent alerts</div><div className="metric-value">{alerts.length}</div><div className="metric-footnote">Latest alerts returned by the alert API</div></article>
        <article className="metric-card"><div className="metric-label">Highest severity</div><div className="metric-value">{highest || '—'}</div><div className="metric-footnote">Across the alerts currently loaded</div></article>
        <article className="metric-card metric-card--accent"><div className="metric-label">Active detections</div><div className="metric-value">{rules.length}</div><div className="metric-footnote">{rules.length - reconRules.length} brute force · {reconRules.length} recon</div></article>
        <article className="metric-card"><div className="metric-label">Event processing</div><div className="metric-value metric-value--status">{apiState === 'connected' ? 'Ready' : 'Offline'}</div><div className="metric-footnote">HTTP ingestion and Syslog listeners</div></article>
      </section>

      <div className="dashboard-grid">
        <section className="panel alerts-panel" aria-labelledby="alerts-title">
          <div className="panel-heading"><div><h2 id="alerts-title">Recent alerts</h2><p>Latest persisted detections from the backend</p></div><button className="text-button" type="button" onClick={openAlerts}>View all <span aria-hidden="true">↗</span></button></div>
          {loadError ? <div className="empty-state"><strong>Alerts could not be loaded</strong><span>Check that the API and database are running.</span></div> : alerts.length ? (
            <div className="alert-list">{alerts.map((alert) => <article className="alert-row" key={alert.alert_id}>
              <span className={`severity-mark severity-mark--${severityName(alert.severity)}`} />
              <div className="alert-copy"><strong>{alert.rule_name}</strong><span>{alert.description || `${alert.source_ip || 'Unknown source'} · ${alert.host_name || 'Unknown host'}`}</span></div>
              <span className="alert-source">SEV {alert.severity}</span><time title={new Date(alert.timestamp).toLocaleString()}>{relativeTime(alert.timestamp)}</time>
            </article>)}</div>
          ) : <div className="empty-state"><strong>No alerts yet</strong><span>Alerts will appear here when an event burst matches a detection rule.</span></div>}
          <div className="panel-note">Alert data is read from <code>/api/v1/alerts</code>.</div>
        </section>

        <section className="panel detections-panel" aria-labelledby="detections-title">
          <div className="panel-heading"><div><h2 id="detections-title">Detection coverage</h2><p>Rules loaded from the backend YAML</p></div><span className="panel-count">{rules.length} RULES</span></div>
          {rules.length ? <div className="compact-rule-list">{previewRules.map((rule) => <article className="compact-rule" key={rule.rule_id}>
            <span className="rule-icon">⌁</span><div><strong>{rule.name}</strong><span>{rule.rule_id} · {rule.mitre_technique} · severity {rule.severity}</span></div>
          </article>)}</div> : <div className="empty-state"><strong>No detection rules loaded</strong><span>Check backend connectivity.</span></div>}
          <button className="add-rule-button" type="button" onClick={openDetections}>Browse detections <span>↗</span></button>
        </section>
      </div>
      <footer className="page-footer">DETECTION TOOL <span>·</span> LOCAL WORKSPACE</footer>
    </main>
  )
}
