# Linux Vector collector

This bundle collects Linux journald/syslog, optional auth/firewall, web, DNS, and audit command execution logs and sends JSON to the SIEM ingest API. It targets Debian, Ubuntu, and Kali hosts with systemd.

## Install

Create an API key in the SIEM, copy this directory to the Linux host, then run:

```sh
sudo ./install-vector-linux.sh --siem-host 192.0.2.10 --siem-port 8000 --api-key 'YOUR_API_KEY'
```

The installer enables the `siem_exec` audit rules and installs Vector. The config is stored at `/etc/vector/vector.yaml`; credentials are stored in `/etc/default/vector` with root-only permissions.

## Service management

```sh
sudo systemctl status vector
sudo journalctl -u vector -f
sudo systemctl status auditd
sudo augenrules --check
```

## Validate collection in an authorized lab

Run only against systems and accounts you own or have permission to test. These examples generate local telemetry; network discovery and password testing should target an isolated lab host.

```sh
sudo nmap -sS -p 22,80 127.0.0.1
sudo hydra -l labuser -p invalid-password ssh://127.0.0.1
sqlmap -u 'http://127.0.0.1/item?id=1' --batch
ldapsearch -x -H ldap://127.0.0.1 -s base
cat /etc/shadow
```

Check the event and alert views in the SIEM after running each command. `auditd` records command execution, while auth, firewall, web, and DNS records depend on the corresponding services and log files being present.

## Native SignalScope Python service

The Python 3.11+ daemon in `agents/linux/` collects auditd process execution and sshd/sudo
authentication events, buffers event batches in SQLite while the API is unavailable, reports
host inventory, syncs centrally managed configuration, and polls the agent-scoped response
queue. It uses only the Python standard library.

Create an agent and its collector key with an admin credential (the raw key is returned once):

```sh
curl -sS -X POST https://signalscope.example/api/v1/agents \
  -H 'X-API-Key: ADMIN_API_KEY' -H 'Content-Type: application/json' \
  -d '{"agent_id":"linux-web-01","name":"Linux web 01","os":"linux","issue_key":true}'
```

Copy the repository's `agents/` directory to `/opt/signalscope-agent`, create a protected
configuration file, and install the service:

```sh
sudo install -d -m 0700 /etc/signalscope /var/lib/signalscope-agent
sudo tee /etc/signalscope/agent.toml >/dev/null <<'EOF'
[agent]
signal_api_url = "https://signalscope.example"
agent_id = "linux-web-01"
agent_api_key = "PASTE_ENROLLMENT_KEY"
heartbeat_interval = 60
buffer_db_path = "/var/lib/signalscope-agent/buffer.sqlite3"
allow_active_response = false
EOF
sudo chmod 0600 /etc/signalscope/agent.toml
sudo install -m 0644 /opt/signalscope-agent/linux/signalscope-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now signalscope-agent
```

`SIGNAL_API_URL`, `AGENT_ID`, `AGENT_API_KEY`, `HEARTBEAT_INTERVAL`, `BUFFER_DB_PATH`, and
`ALLOW_ACTIVE_RESPONSE` environment variables override the corresponding TOML values. Active
response is disabled by default; when enabled, the daemon validates a fixed allowlist and
never executes a shell command. Firewall operations require `ufw` or `iptables`, and process
termination uses `SIGTERM`.

Check service health and the default safe response mode with:

```sh
sudo systemctl status signalscope-agent
sudo journalctl -u signalscope-agent -n 50 --no-pager
```

Dispatch a `block_ip` or `collect_diagnostics` task for the enrolled agent to verify that the
default dry-run acknowledges it without modifying firewall or process state. Set
`ALLOW_ACTIVE_RESPONSE=true` only through an approved local policy when real response
execution is explicitly desired.
