# My Detection Tool

A monorepo for a security operations and detection platform, with separate React and FastAPI applications. The backend includes durable event ingestion, normalization, brute-force correlation, hot-reloaded rules, and alert/event storage.

```text
backend/
└── app/
    ├── api/v1/endpoints/  HTTP API by resource
    ├── core/              Settings, auth, logging, shared policy
    ├── db/                Database sessions and repositories
    ├── engine/            Redis sliding-window correlation
    ├── ingestor/          UDP/TCP Syslog collectors
    ├── normalizer/        Linux, Windows, and JSON decoders
    ├── alerts/            Alert storage and event linkage
    ├── integrations/      External security and ticketing connectors
    ├── models/            Persistence models
    ├── schemas/           API data shapes
    ├── services/          Application workflows
    └── workers/           Background ingestion and detection jobs

frontend/
└── src/
    ├── app/               App-wide setup
    ├── features/          Alerts, dashboards, detections, sources,
    │                      investigations, rules, and agents
    └── shared/            API client, reusable components, layouts, utilities
```

```text
rules/
├── reconnaissance.yml    Network, DNS, and web scanning detections
├── credential_access.yml Brute force and credential theft detections
└── discovery.yml         Host, account, SMB, LDAP, and kill-chain detections
```

Start the backend stack with `cp .env.example .env && docker compose up --build`. See the [project scope and roadmap](docs/project-scope-and-roadmap.md) for the end goal and MITRE roadmap, the [agent manager plan](docs/agent-manager-plan.md) for the planned Wazuh-style agent registry, the [IP tracker plan](docs/ip-tracker-plan.md) for IP enrichment and attack-path tracing, the [system overview](docs/system-overview.md) for the architecture and end-to-end flow, the [live attack validation](docs/live-attack-validation.md) for the real-tool test run and its limitations, the [SIEM backend guide](docs/siem-backend.md), [backend setup](backend/README.md), and [frontend setup](frontend/README.md) for details. The frontend provides API-backed overview, alerts, and detections pages, plus collector status and triage starting points. Self-service agent enrollment, case management, and a privileged active-response worker are not part of this MVP.
# Isolated SSH detection lab

An optional disposable SSH target and Hydra client are available for local
detection testing. Both run on an internal Compose network; the SSH server has
no published host port and forwards `authpriv` records to the SIEM Syslog
collector. Start the lab with:

```sh
docker compose --profile lab up -d --build app ssh-test ssh-client
```

Use the `LAB_SSH_USER` and `LAB_SSH_PASSWORD` environment variables to set the
lab credentials. Defaults are `siemtest` and `change-this-lab-password`.

Generate five incorrect password attempts against only the isolated lab SSH
server. The command stops after the supplied five-password list is exhausted:

```sh
docker compose exec ssh-client sh -lc 'printf "bad-one\\nbad-two\\nbad-three\\nbad-four\\nbad-five\\n" >/tmp/lab-passwords.txt && hydra -l siemtest -P /tmp/lab-passwords.txt -t 1 ssh://ssh-test:22'
```

Five failures from the same source/target within 60 seconds should fire Rule
1001. Check `/api/v1/events` and `/api/v1/alerts` for the records. Stop the lab
when finished with `docker compose --profile lab stop ssh-test ssh-client`.
