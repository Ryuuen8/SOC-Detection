import { useEffect, useState } from 'react'
import StatusBadge from '../../shared/components/StatusBadge.jsx'
import { getHealth } from '../../shared/api/client.js'

const ingestExample = `curl -X POST http://localhost:8000/api/v1/ingest \\
  -H 'Content-Type: application/json' \\
  -H 'X-API-Key: YOUR_AGENT_TOKEN' \\
  -d '{"host":{"name":"test-host","os":"linux"},"source":{"ip":"198.51.100.24"},"user":{"name":"admin"},"event":{"category":"authentication","outcome":"failure"}}'`

export default function Sources() {
  const [status, setStatus] = useState('checking')
  useEffect(() => {
    let active = true
    getHealth().then(() => { if (active) setStatus('available') }).catch(() => { if (active) setStatus('unavailable') })
    return () => { active = false }
  }, [])
  const tone = status === 'available' ? 'good' : status === 'unavailable' ? 'bad' : 'neutral'
  return <main className="workspace-page">
    <div className="eyebrow"><span className="eyebrow-dot" /> COLLECTION</div>
    <div className="page-heading"><div><h1>Data sources</h1><p>HTTP JSON and Syslog collectors for endpoint and application telemetry.</p></div><StatusBadge tone={tone}><span className="badge-dot" /> API {status}</StatusBadge></div>
    <div className="inline-notice">The backend accepts events but does not maintain an agent registry. This page shows collector interfaces, not individual agent enrollment or last-seen status.</div>
    <section className="source-grid">
      <article className="panel source-card"><div className="source-card-head"><span className="source-icon">⇄</span><StatusBadge tone={tone}>{status === 'available' ? 'Reachable' : status === 'unavailable' ? 'Offline' : 'Checking'}</StatusBadge></div><div className="rule-id">HTTP · JSON</div><h2>Endpoint agent ingestion</h2><p>Submit normalized authentication, network, web, or process events. The API queues records for background processing.</p><div className="source-endpoint"><span>POST</span><code>/api/v1/ingest</code></div><div className="source-endpoint"><span>ALIAS</span><code>/api/v1/events</code></div></article>
      <article className="panel source-card"><div className="source-card-head"><span className="source-icon">⌁</span><StatusBadge tone={tone}>{status === 'available' ? 'Listener started' : status === 'unavailable' ? 'Offline' : 'Checking'}</StatusBadge></div><div className="rule-id">SYSLOG · RFC STYLE</div><h2>Syslog forwarders</h2><p>Send line-oriented logs over UDP or TCP. SSH/PAM, firewall drops, web access, and host process events normalize into the SIEM.</p><div className="source-endpoint"><span>UDP</span><code>localhost:514</code></div><div className="source-endpoint"><span>TCP</span><code>localhost:514</code></div></article>
    </section>
    <section className="panel setup-panel"><div><div className="eyebrow">QUICK START</div><h2>Send a test authentication failure</h2><p>Replace the token with an active agent API key.</p></div><pre><code>{ingestExample}</code></pre></section>
    <section className="panel event-access-note"><strong>Analyst API key</strong><span>Save an analyst API key in the top bar (or on the Events page) to load the overview, alerts, detections, investigations, and event search. The key stays in this browser and is sent in the X-API-Key header.</span></section>
  </main>
}
