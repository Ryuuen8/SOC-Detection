import { useEffect, useState } from 'react'
import { useApiKey } from './shared/api/ApiKeyContext.jsx'
import Dashboard from './features/dashboards/Dashboard.jsx'
import Alerts from './features/alerts/Alerts.jsx'
import Detections from './features/detections/Detections.jsx'
import Sources from './features/sources/Sources.jsx'
import Investigations from './features/investigations/Investigations.jsx'
import Events from './features/events/Events.jsx'
import { getAlerts, getRules } from './shared/api/client.js'

const pages = {
  overview: { label: 'Overview', icon: '◫', component: Dashboard },
  alerts: { label: 'Alerts', icon: '⌕', component: Alerts },
  events: { label: 'Events', icon: '≋', component: Events },
  detections: { label: 'Detections', icon: '⌁', component: Detections },
  sources: { label: 'Data sources', icon: '▤', component: Sources },
  investigations: { label: 'Investigations', icon: '◎', component: Investigations },
}

function currentPage() {
  const key = window.location.hash.slice(1)
  return pages[key] ? key : 'overview'
}

export default function App() {
  const [view, setView] = useState(currentPage)
  const [alertCount, setAlertCount] = useState(0)
  const [ruleCount, setRuleCount] = useState(0)
  const { apiKey, setApiKey } = useApiKey()
  const [keyDraft, setKeyDraft] = useState(apiKey)
  useEffect(() => {
    const sync = () => setView(currentPage())
    window.addEventListener('hashchange', sync)
    return () => window.removeEventListener('hashchange', sync)
  }, [])
  useEffect(() => { setKeyDraft(apiKey) }, [apiKey])
  useEffect(() => {
    if (!apiKey) {
      setAlertCount(null)
      setRuleCount(null)
      return
    }
    getAlerts(250).then((data) => setAlertCount(data.length)).catch(() => setAlertCount(null))
    getRules().then((data) => setRuleCount(data.length)).catch(() => setRuleCount(null))
  }, [apiKey])

  const submitKey = (event) => {
    event.preventDefault()
    setApiKey(keyDraft)
  }
  const clearKey = () => {
    setApiKey('')
    setKeyDraft('')
  }
  const Page = pages[view].component
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#overview" aria-label="Detection Tool overview">
          <span className="brand-mark"><span /></span><span className="brand-name">signal<span> / </span>scope</span>
        </a>
        <div className="nav-label">OPERATIONS</div>
        <nav aria-label="Main navigation">
          {Object.entries(pages).map(([key, page], index) => <ReactNavLink key={key} id={key} page={page} active={view === key} count={key === 'alerts' ? alertCount : key === 'detections' ? ruleCount : null} secondary={index === 3} />)}
        </nav>
        <div className="sidebar-bottom"><span className="sidebar-pulse" /> LOCAL WORKSPACE <span className="sidebar-version">v0.2</span></div>
      </aside>
      <div className="main-column">
        <header className="topbar">
          <span>My Detection Tool</span>
          <form className="topbar-key" onSubmit={submitKey}>
            <span className={`api-key-state${apiKey ? ' api-key-state--set' : ''}`}><span className="badge-dot" />API KEY {apiKey ? 'SET' : 'REQUIRED'}</span>
            <input aria-label="Analyst API key" autoComplete="off" onChange={(event) => setKeyDraft(event.target.value)} placeholder="Paste analyst API key" type="password" value={keyDraft} />
            <button className="topbar-key-button" type="submit">Save</button>
            {apiKey && <button className="topbar-key-button" onClick={clearKey} type="button">Clear</button>}
          </form>
          <span className="topbar-right">DEVELOPMENT ENVIRONMENT <span className="topbar-indicator" /></span>
        </header>
        <Page />
      </div>
    </div>
  )
}

function ReactNavLink({ id, page, active, count, secondary }) {
  return <>
    {secondary && <div className="nav-label nav-label--secondary">MANAGE</div>}
    <a className={`nav-link${active ? ' nav-link--active' : ''}`} href={`#${id}`} aria-current={active ? 'page' : undefined}>
      <span className={`nav-icon${id === 'alerts' ? ' nav-icon--warm' : ''}`}>{page.icon}</span>{page.label}
      {count !== null && count !== undefined && <span className="nav-count">{count === null ? '—' : count}</span>}
    </a>
  </>
}
