# Frontend

Vite + React analyst interface for the FastAPI SIEM backend.

## Getting started

Start the backend stack from the repository root with `docker compose up --build`, then in another terminal:

```bash
cd frontend
npm install
npm run dev
```

Vite proxies `/api` requests to `http://127.0.0.1:8000`. The API base can be changed with `VITE_API_BASE_URL` (for example, `http://localhost:8000/api`).

## Workspace pages

- **Overview** — API health, latest alerts, and a summary of configured detections.
- **Alerts** — persisted backend alerts with severity, ATT&CK tactic, rule, and text filters.
- **Events** — normalized authentication, network, web, and process timelines with API-backed category, source IP, destination port, and HTTP path filters. Save an analyst API key in this browser to access the protected event-search API.
- **Detections** — hot-loaded rules with ATT&CK tactic/search filters and alternate threshold conditions.
- **Data sources** — HTTP and Syslog collector endpoints and backend reachability. Agent enrollment is not tracked yet.
- **Investigations** — recent alerts as triage candidates. Case creation and notes are not implemented in the backend yet.

The app reads `GET /api/v1/health`, `GET /api/v1/alerts`, `GET /api/v1/rules`, and (when an analyst key is saved) `GET /api/v1/events`. The backend guide in `../docs/siem-backend.md` has API and deployment details.

## Scripts

- `npm run dev` — start the local development server
- `npm run build` — create a production build in `dist/`
- `npm run preview` — preview the production build locally

## Structure

```text
frontend/src/
├── features/
│   ├── alerts/          # Alert triage list
│   ├── dashboards/      # Overview dashboard
│   ├── detections/      # YAML-backed detection list
│   ├── investigations/ # Alert triage candidates
│   └── sources/         # Ingestion endpoint status and setup
├── shared/
│   ├── api/             # Backend API client
│   └── components/      # Shared UI components
├── App.jsx              # Navigation and workspace shell
└── styles.css           # Global and page styles
```
