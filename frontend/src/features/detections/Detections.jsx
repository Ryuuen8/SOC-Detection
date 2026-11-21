import { useEffect, useMemo, useState } from 'react'
import StatusBadge from '../../shared/components/StatusBadge.jsx'
import { getRules } from '../../shared/api/client.js'
import { useApiKey } from '../../shared/api/ApiKeyContext.jsx'

function ruleThreshold(rule) {
  const distinct = rule.distinct_threshold
    ? ` · ${rule.distinct_threshold} unique`
    : rule.distinct_thresholds?.length
      ? ` · unique values ${rule.distinct_thresholds.join(' or ')}`
      : ''
  return `${rule.threshold}${distinct}`
}

export default function Detections() {
  const { apiKey } = useApiKey()
  const [rules, setRules] = useState([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [tactic, setTactic] = useState('All tactics')
  const [query, setQuery] = useState('')
  useEffect(() => {
    let active = true
    if (!apiKey) {
      setRules([])
      setError('Save an analyst API key in the top bar to load rules')
      setLoading(false)
      return () => { active = false }
    }
    setLoading(true)
    setError('')
    getRules().then((data) => { if (active) setRules(data) }).catch((reason) => { if (active) setError(reason.message) }).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [apiKey])

  const tactics = useMemo(() => [...new Set(rules.map((rule) => rule.mitre_tactic).filter(Boolean))].sort(), [rules])
  const visible = useMemo(() => rules.filter((rule) => {
    const matchesTactic = tactic === 'All tactics' || rule.mitre_tactic === tactic
    const haystack = `${rule.rule_id} ${rule.name} ${rule.description} ${rule.mitre_technique}`.toLowerCase()
    return matchesTactic && haystack.includes(query.toLowerCase())
  }), [rules, tactic, query])
  const coverage = tactics.join(' · ')

  return <main className="workspace-page">
    <div className="eyebrow"><span className="eyebrow-dot" /> DETECTION ENGINE</div>
    <div className="page-heading"><div><h1>Detections</h1><p>Live rule definitions from the backend, including brute-force and reconnaissance coverage.</p></div><StatusBadge tone="good"><span className="badge-dot" /> YAML rules</StatusBadge></div>
    <div className="rule-summary"><strong>{rules.length}</strong><span>configured rules</span><span className="summary-divider" /><span>ATT&amp;CK coverage · {coverage || 'loading'}</span></div>
    <div className="detection-toolbar">
      <label>ATT&amp;CK tactic<select value={tactic} onChange={(event) => setTactic(event.target.value)}><option>All tactics</option>{tactics.map((name) => <option key={name}>{name}</option>)}</select></label>
      <label>Search rules<input onChange={(event) => setQuery(event.target.value)} placeholder="Rule ID, name, technique" value={query} /></label>
      <span className="result-count">{visible.length} of {rules.length} rules</span>
    </div>
    {loading && <div className="panel empty-state"><strong>Loading detection rules…</strong></div>}
    {error && <div className="panel empty-state"><strong>Could not load rules</strong><span>{error}. Check that the backend is available.</span></div>}
    {!loading && !error && !visible.length && <div className="panel empty-state"><strong>No matching rules</strong><span>Change the ATT&amp;CK tactic or search terms.</span></div>}
    {!loading && !error && visible.length > 0 && <section className="rule-grid">{visible.map((rule) => <article className="panel rule-detail" key={rule.rule_id}>
      <div className="rule-detail-top"><span className="rule-icon">⌁</span><StatusBadge tone="good">Enabled</StatusBadge></div>
      <div className="rule-id">RULE {rule.rule_id} · {rule.mitre_tactic}</div><h2>{rule.name}</h2><p>{rule.description}</p>
      <div className="rule-detail-meta"><div><span>SEVERITY</span><strong>{rule.severity} / 15</strong></div><div><span>ATT&amp;CK TECHNIQUE</span><strong>{rule.mitre_technique}</strong></div><div><span>WINDOW</span><strong>{rule.timeframe}s</strong></div><div><span>THRESHOLD</span><strong>{ruleThreshold(rule)}</strong></div></div>
      <div className="rule-selection"><span>SELECTION</span><code>{Object.entries(rule.selection || {}).map(([key, value]) => `${key} = ${JSON.stringify(value)}`).join(' · ')}</code></div>
      {rule.distinct_fields?.length > 0 && <div className="rule-selection"><span>DISTINCT FIELDS</span><code>{rule.distinct_fields.join(' · ')}</code></div>}
      {rule.alternates?.map((alternate, index) => <div className="rule-alternate" key={`${rule.rule_id}-${index}`}><span>ALTERNATE CONDITION</span><code>{Object.entries(alternate.selection || {}).map(([key, value]) => `${key} = ${JSON.stringify(value)}`).join(' · ')} · threshold {alternate.threshold} / {alternate.timeframe}s</code></div>)}
    </article>)}</section>}
    <p className="page-footnote">Rules in the root <code>rules/</code> folder are hot-reloaded after valid YAML edits; no backend restart is needed.</p>
  </main>
}
