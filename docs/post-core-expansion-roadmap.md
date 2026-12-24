# SignalScope — Post Core Expansion Roadmap

## Phase 0 / Immediate Next Step: SignalScope Workbench UI/UX & Analyst Power-Tools Upgrade (in progress)

Targeted upgrade of the SOC analyst frontend (`frontend/src/`) preserving the light-mode palette
(`#F8FAFC` canvas, `#FFFFFF` cards, `#E2E8F0` 1px borders, sans-serif UI + tabular monospace for
IPs, rule numbers, timestamps) and 100% compatibility with the FastAPI backend
(`/api/v1/alerts`, `/api/v1/events`, `/api/v1/agents`, `/api/v1/intel`, `/api/v1/forensics`,
`/api/v1/auth`).

### Completed / in-progress enhancements

- **⌘K / Ctrl+K Command Palette** (`components/CommandPalette.jsx`): global shortcut wired from
  `TopBar.jsx`; keyboard-navigable modal for instant navigation (Overview, Alerts, Events, Kill
  Chains, IOC Pivot, Agents, Detection Rules, Data Sources), quick jumps to rules (`#4001`,
  `#8401`, `#9001`), active hosts, and recent `detected_tool` values, plus time-range switching
  (`15m`, `1h`, `24h`, `7d`) and manual refresh.
- **Alert burst grouping / deduplication** (`pages/Alerts.jsx`): "Group bursts" toggle (on by
  default when alert count > 25) collapses consecutive identical `(rule_number, source.ip,
  host.name)` alerts within a 5-minute window into expandable parent rows (`Rule 4001 · SQL
  Injection Attempt · ×492 events`) so high-volume `sqlmap`/`ffuf` bursts never bury Rule 9001
  kill chains.
- **Keyboard-driven triage** (`pages/Alerts.jsx`): `/` focuses the search bar, `j`/`k` moves
  focus through the table and updates the forensic drawer in real time, `e` transitions the
  focused alert to `investigating` via `PATCH /api/v1/alerts/{id}/triage`, `x` toggles row
  checkbox selection for `POST /api/v1/alerts/bulk-triage`.
- **View mode toggle** (`pages/Alerts.jsx`): `Drawer` vs `Split Pane` to dock the Forensic
  Inspector below the Alerts table for side-by-side comparison.
- **One-click value pivot popovers** (`pages/Alerts.jsx`, `pages/Events.jsx`): `source.ip`,
  `host.name`, `detected_tool`, and `user.name` badges open a 4-action popover — Filter +,
  Exclude −, Pivot to IOC / Forensics, SOAR: Block IP / Isolate Host.
- **Visual process execution tree** (`components/alerts/AlertDrawer.jsx`): Forensic Context tab
  renders `process_tree` from `GET /api/v1/forensics/alerts/{id}/context` as an indented
  node-link execution hierarchy with monospace `command_line` and user/privilege pills, above the
  chronological −5m to +5m timeline.
- **TopBar auth pill & density toggle** (`components/layout/TopBar.jsx`): non-truncating identity
  pill (`{user} · {ROLE}`) with full subject in hover tooltip and Credentials modal; the legacy
  Dark toggle replaced by a `Compact`/`Comfortable` table density toggle persisted in
  `localStorage`.
- **KPI rhythm & tool attribution** (`pages/Overview.jsx`): primary tool name on one line
  (`SQLi Probe`) with a compact muted sub-pill (`Unconfirmed UA`) so all four KPI cards share
  identical height and baseline.
- **Alert activity chart** (`pages/Overview.jsx`): X-axis bucket labels computed dynamically from
  the active time range (`15m`/`1h`/`24h`/`7d`/`All`); square-root height scaling with a minimum
  visible bar so a single 492-event spike no longer flattens other buckets; hover tooltips with
  exact Critical / High / Medium / Low counts and timestamp ranges per bucket.
- **TA0011 rule counter & 7×2 MITRE heatmap** (`constants/mitre.js`, `pages/Overview.jsx`):
  tactic slug normalization matches `command-and-control`, `command_and_control`, and
  `Command and Control`; TA0011 shows its 4 active rules. The 13 tactics and Rule 9001
  Kill-Chain Escalation summary tile form a responsive 7×2 heatmap grid (7 tactics on row 1,
  then 6 tactics plus the summary tile) with proportional heat shading (`#F8FAFC` → soft amber
  → soft crimson) and no cramped wrapping.
- **Top Entities posture panel** (`pages/Overview.jsx`): 2-column summary inside the Detection
  Engine card — Top Source IPs with Stage 1 reputation pill (`MALICIOUS IOC` vs `INTERNAL`,
  click → `/ioc?q=<ip>`) and Top Targeted Hosts with Agent Manager status dot (green `Active` vs
  red `Disconnected`, click → `/alerts?host=<host>`).

---

## 1. Native Cross-Platform Endpoint Agent

Go/Rust-based endpoint sensor with local buffering, scheduled and on-demand scans, tamper
protection, and enrolled-agent key rotation. Extends the Agent Manager inventory with live
sensor health and active-response capabilities (isolate host, block IP, quarantine file).

## 2. UEBA Behavioral Analytics

Baseline peer-group modeling per host/user: anomalous login times, impossible travel, unusual
process ancestry, and data exfiltration patterns. Feeds Rule 9001-style escalations with risk
scores and anomaly timelines in the Forensic Drawer.

## 3. SOAR Playbooks & Reporting

YAML-defined playbooks triggered by alert severity/tactic: auto-block IOC, isolate host, create
ticket, notify on-call. PDF/CSV executive and technical reports with attack-surface timelines and
Mitre ATT&CK coverage mapping.

## 4. Local LLM-Assisted SOC Triage

On-prem LLM summarizing alert context (process tree, IP reputation, host timeline) into
investigation narratives, suggested triage decisions, and SOAR playbook recommendations — with
human-in-the-loop approval before any response action.

---

### Release cadence

Phase 0 targets the next weekly release; Phases 1–4 follow quarterly, gated by FastAPI backend
coverage and SOC feedback from the workbench preview.
