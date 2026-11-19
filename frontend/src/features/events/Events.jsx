import { useCallback, useEffect, useState } from 'react'
import { getEvents, getSavedApiKey, saveApiKey } from '../../shared/api/client.js'

function outcomeTone(outcome) {
  if (outcome === 'failure' || outcome === 'blocked') return 'event-outcome--bad'
  if (outcome === 'success') return 'event-outcome--good'
  return ''
}

export default function Events() {
  const [apiKey, setApiKey] = useState(getSavedApiKey)
  const [filters, setFilters] = useState({ category: '', source_ip: '', destination_port: '', http_path: '' })
  const [events, setEvents] = useState([])
  const [state, setState] = useState('idle')
  const [error, setError] = useState('')

  const load = useCallback(async (query = filters) => {
    if (!getSavedApiKey()) {
      setState('idle')
      setError('Enter an API key to search normalized events.')
      return
    }
    setState('loading')
    try {
      const data = await getEvents({ ...query, limit: 200 })
      setEvents(data)
      setError('')
      setState('ready')
    } catch (reason) {
      setError(reason.message === 'Request failed (401)' ? 'The API key was rejected. Check the key and save it again.' : `${reason.message}. Check that the backend is running.`)
      setState('error')
    }
  }, [filters])

  useEffect(() => {
    if (getSavedApiKey()) load({ category: '', source_ip: '', destination_port: '', http_path: '' })
  }, [])

  const updateFilter = (key, value) => setFilters((current) => ({ ...current, [key]: value }))
  const submitKey = (event) => {
    event.preventDefault()
    saveApiKey(apiKey)
    load()
  }
  const submitFilters = (event) => {
    event.preventDefault()
    load(filters)
  }

  return <main className="workspace-page">
    <div className="eyebrow"><span className="eyebrow-dot" /> FORENSICS</div>
    <div className="page-heading"><div><h1>Normalized events</h1><p>Search authentication, network, web, and process telemetry stored by the SIEM.</p></div><button className="secondary-button" onClick={() => load()} type="button">↻ Refresh</button></div>

    <form className="panel api-key-panel" onSubmit={submitKey}>
      <label htmlFor="analyst-api-key">Analyst API key</label>
      <input id="analyst-api-key" autoComplete="off" onChange={(event) => setApiKey(event.target.value)} placeholder="Paste an API key with event search access" type="password" value={apiKey} />
      <button className="secondary-button" type="submit">Save key</button>
      {apiKey && <button className="text-button" onClick={() => { setApiKey(''); saveApiKey(''); setEvents([]); setError('API key removed from this browser.') }} type="button">Clear</button>}
      <span className="form-hint">Stored in this browser only; sent in the X-API-Key header.</span>
    </form>

    <form className="panel event-filter-panel" onSubmit={submitFilters}>
      <label>Category<select value={filters.category} onChange={(event) => updateFilter('category', event.target.value)}><option value="">All categories</option><option value="authentication">Authentication</option><option value="network">Network</option><option value="web">Web</option><option value="process">Process</option></select></label>
      <label>Source IP<input onChange={(event) => updateFilter('source_ip', event.target.value)} placeholder="e.g. 198.51.100.8" value={filters.source_ip} /></label>
      <label>Destination port<input inputMode="numeric" onChange={(event) => updateFilter('destination_port', event.target.value)} placeholder="443" value={filters.destination_port} /></label>
      <label>HTTP path<input onChange={(event) => updateFilter('http_path', event.target.value)} placeholder="/.env" value={filters.http_path} /></label>
      <button className="secondary-button" type="submit">Apply filters</button>
    </form>

    {error && <div className="inline-notice">{error}</div>}
    {state === 'loading' && <div className="panel empty-state"><strong>Loading events…</strong></div>}
    {state === 'ready' && !events.length && <div className="panel empty-state"><strong>No matching events</strong><span>Adjust the filters or send telemetry through HTTP or Syslog.</span></div>}
    {state === 'ready' && events.length > 0 && <section className="panel event-table-panel">
      <div className="panel-heading"><div><h2>Event timeline</h2><p>Most recent normalized records</p></div><span className="panel-count">{events.length} EVENTS</span></div>
      <div className="event-table-scroll"><table className="event-table"><thead><tr><th>Time</th><th>Category / outcome</th><th>Source</th><th>Target</th><th>Identity / activity</th></tr></thead><tbody>
        {events.map((item) => {
          const category = item['event.category'] || 'unknown'
          const outcome = item['event.outcome'] || 'unknown'
          const target = [item.host?.name, item.destination?.ip, item.destination?.port].filter(Boolean).join(' · ') || '—'
          const activity = item.http?.path || item.process?.command_line || item.user?.name || item['event.action'] || '—'
          return <tr key={item.event_id}>
            <td><time title={new Date(item.timestamp).toLocaleString()}>{new Date(item.timestamp).toLocaleString()}</time></td>
            <td><span className="event-category">{category}</span><span className={`event-outcome ${outcomeTone(outcome)}`}>{outcome}</span></td>
            <td>{item.source?.ip || '—'}</td><td>{target}</td><td className="event-activity" title={activity}>{activity}</td>
          </tr>
        })}
      </tbody></table></div>
    </section>}
  </main>
}
