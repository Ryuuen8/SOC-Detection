# Live Attack Validation on the Kali VM

Date: 2026-11-28 (tests ran 2026-11-27 23:59 UTC to 2026-11-28 00:06 UTC)

## 1. Purpose

This record documents an end-to-end validation of the running SIEM/SOC stack with **real attack tools** available on the Kali VM. The goal was to confirm that real attacker behaviour — not only pytest fixtures — produces normalized events, persisted alerts, alert-to-event links, and cross-tactic escalation through the existing collection paths.

It is a validation run, not a penetration test of a third-party system: every target was either the project's isolated Compose lab or the local FastAPI service itself.

## 2. System under test

The following was read before testing:

| Area | Finding |
| --- | --- |
| Stack | `app` (FastAPI, Syslog UDP/TCP :514, stream workers, correlator, rule watcher), `redis`, `postgres`, plus the optional `lab` profile (`ssh-test`, `ssh-client`) |
| Ingestion | `POST /api/v1/ingest` (API-key + rate limit), UDP/TCP Syslog :514 (unauthenticated), and the FastAPI HTTP access middleware that publishes every response as a `web` event |
| Processing | Redis Stream `stream:raw_events` → decoders → `normalized_events` in PostgreSQL → stateful correlation → `stream:alerts_outbox` → `alerts` / `alert_events` |
| Rules | `rules/reconnaissance.yml`, `rules/credential_access.yml`, `rules/discovery.yml`, `rules/initial_access.yml`; hot-reloaded from the bind mount |
| Correlation | Redis sorted-set sliding windows with `threshold`, `distinct_field`, `group_by`, cooldowns, `correlation_type: recon_to_bruteforce`, `cross_tactic`, and brute-force priming for rule 1004 |
| Network exposure | API on `0.0.0.0:8000`, Syslog on `0.0.0.0:514/udp` and `/tcp`; lab network is internal |

**State before the run:** 9 alerts and 1,000 normalized events (the API returns at most 1,000), all from 2026-11-24, fired only by rules 2003 and 2004. `SIEM_ALLOWLIST` was empty.

**State after the run:** 51 alerts total, i.e. **42 new alerts** covering 24 distinct rule IDs.

## 3. Prerequisites and setup

Starting the stack and lab (already running during this test):

```sh
docker compose --profile lab up -d --build app ssh-test ssh-client
```

Tools confirmed present on the VM: `nmap`, `hydra`, `gobuster`, `dig`, `curl`, `ldapsearch`, `enum4linux`, `smbclient`, `logger`, `python3`.

A dedicated API key was created instead of reusing the environment bootstrap key:

```sh
docker compose exec -T app python -m app.cli create-key \
  --agent-id attack-test --source-name "Kali detection validation" --admin
```

The returned key was written to a file **outside the repository** and passed as `X-API-Key` for all read queries. Do not commit API keys to this repository or to frontend environment files.

Useful verification queries:

```sh
# $KEY holds the test key
curl -s -H "X-API-Key: $KEY" 'http://127.0.0.1:8000/api/v1/alerts?limit=1000'
curl -s -H "X-API-Key: $KEY" 'http://127.0.0.1:8000/api/v1/events?event_category=authentication&limit=1000'
curl -s -H "X-API-Key: $KEY" "http://127.0.0.1:8000/api/v1/alerts/<alert_id>/events"
```

## 4. Tests, commands, and observed detections

### 4.1 Single-host SSH brute force (Hydra)

Real password guessing against the isolated SSH target. Its `authpriv` records are forwarded by rsyslog to the SIEM Syslog listener.

```sh
docker compose exec -T ssh-client sh -lc \
  'printf "bad-one\nbad-two\nbad-three\nbad-four\nbad-five\n" >/tmp/lab-passwords.txt && \
   timeout 90 hydra -l siemtest -P /tmp/lab-passwords.txt -t 1 -I ssh://ssh-test:22'
```

Hydra completed with 0 valid passwords. Rule **1001** fired at `23:59:33Z` (source `172.19.0.3`, lab host `04511c7b295e`). The alert had exactly **5 linked events**: one PAM authentication failure and four `Failed password for siemtest` records, all decoded to `event.category=authentication`, `event.outcome=failure`, user `siemtest`.

### 4.2 Password spraying across accounts

```sh
docker compose exec -T ssh-client sh -lc \
  'printf "siemtest\nadmin\nroot\ntestuser\n" >/tmp/lab-users.txt; \
   printf "spray-one\nspray-two\nspray-three\n" >/tmp/lab-spray.txt; \
   timeout 120 hydra -L /tmp/lab-users.txt -P /tmp/lab-spray.txt -t 2 -I ssh://ssh-test:22'
```

12 failures across 4 usernames. Rule **1002** fired (`00:00:36Z`, severity 11) via the `user.name` distinct threshold, and rule **1001** fired again for the same source.

### 4.3 Brute force followed by valid account compromise

A real successful SSH login was placed last in the Hydra password list. Replace the password with your `LAB_SSH_PASSWORD` value if it was changed.

```sh
docker compose exec -T -e PASS="$LAB_SSH_PASSWORD" ssh-client sh -lc \
  'printf "%s\n" not-it still-not-it "$PASS" >/tmp/final.txt && \
   timeout 90 hydra -l siemtest -P /tmp/final.txt -t 1 -I ssh://ssh-test:22'
```

Hydra reported one valid password. The `Accepted password for siemtest from 172.19.0.3` record decoded to `event.outcome=success` and produced:

| Time (UTC) | Rule | Severity | Meaning |
| --- | --- | --- | --- |
| 00:01:10 | 4005 | 11 | Valid account after failures |
| 00:01:11 | 1004 | 15 | Brute force followed by compromise |
| 00:01:11 | 9001 | 15 | Cross-tactic escalation (Credential Access + Initial Access for one source) |

This confirms that the brute-force priming in the correlator reaches rule 1004 and that fired alerts — not merely raw events — feed rule 9001.

### 4.4 Distributed credential stuffing from four source IPs

Four short-lived containers on the same internal Docker network, each with a distinct IP, attacked the same account. This exercises the `distinct_field: source.ip` threshold of rule 1003 with genuinely different sources.

```sh
LAB_NET="$(docker network ls --format '{{.Name}}' | grep ssh_lab)"
for i in 1 2 3 4; do
  docker rm -f "stuff$i" >/dev/null 2>&1 || true
  docker run -d --name "stuff$i" --network "$LAB_NET" \
    my-detection-tool-ssh-client sleep infinity >/dev/null
done
for i in 1 2 3 4; do
  docker exec -d "stuff$i" sh -lc \
    'printf "stuff-a\nstuff-b\nstuff-c\nstuff-d\nstuff-e\n" >/tmp/p.txt; \
     timeout 90 hydra -l siemtest -P /tmp/p.txt -t 1 -I ssh://ssh-test:22 >/tmp/h.out 2>&1'
done
```

Result: 24 failures, 6 from each of `172.19.0.5`–`172.19.0.8`. Rules **1003** (×2, severity 12) and **1001** (×4) fired. Rule 1003 firing twice is expected: it groups by host/account and re-fires as additional distinct source IPs cross the threshold, subject to its cooldown.

### 4.5 Web directory and vulnerability enumeration (Gobuster)

FastAPI's access middleware records the full request path and status for every response. Host-originated traffic appears from the Docker gateway `172.18.0.1`.

```sh
head -60 /usr/share/dirb/wordlists/common.txt | grep -v '^$' > /tmp/opencode/webwords.txt
printf '%s\n' .env .git/config wp-login.php phpmyadmin actuator/env \
  server-status backup.zip swagger.json >> /tmp/opencode/webwords.txt
timeout 90 gobuster dir -u http://127.0.0.1:8000 -w /tmp/opencode/webwords.txt \
  -t 10 --no-error -q -o /tmp/opencode/gobuster.out
```

Result: **2003** (`00:01:42Z`, 25+ 404s across 15+ distinct paths) and **2004** (`00:01:43Z`, sensitive/admin paths) fired from the same source.

### 4.6 SQL injection, traversal, XSS, and command injection (curl)

Payloads were sent with `--path-as-is`. The rules match the **literal recorded `http.path`**; URL-encoded spaces do not satisfy a selector such as `union select`, so payloads were chosen that remain literal after encoding (`pg_sleep(`, `information_schema`, `@@version`, `%2e%2e%2f`, `%3cscript%3e`, `onerror=`).

```sh
curl --path-as-is -s -o /dev/null 'http://127.0.0.1:8000/?id=1%20AND%20pg_sleep(5)--'
curl --path-as-is -s -o /dev/null 'http://127.0.0.1:8000/?id=1+and+(select+1+from+information_schema.tables)'
curl --path-as-is -s -o /dev/null 'http://127.0.0.1:8000/?id=1+union+select+@@version'
curl --path-as-is -s -o /dev/null 'http://127.0.0.1:8000/../../../../etc/passwd'
curl --path-as-is -s -o /dev/null 'http://127.0.0.1:8000/?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd'
curl --path-as-is -s -o /dev/null 'http://127.0.0.1:8000/?q=%3cscript%3ealert(1)%3c/script%3e'
curl --path-as-is -s -o /dev/null 'http://127.0.0.1:8000/?q=%3cimg%20src=x%20onerror=alert(1)%3e'
```

Result:

| Rule | Count | Note |
| --- | --- | --- |
| 4001 | 3 | Severity raised to **15** because the matching requests returned HTTP 200 |
| 4002 | 3 | Literal `../` and encoded `%2e%2e%2f` traversal |
| 4003 | 2 | Encoded `<script>` and `onerror=` |
| 9001 | 1 | Cross-tactic escalation for the web source IP |

### 4.7 DNS AXFR and NXDOMAIN enumeration (dig)

A local DNS stub listened on UDP and TCP 5353, emitted BIND-style query lines to the SIEM Syslog listener, and answered with REFUSED/NXDOMAIN. The stub source is reproduced in Appendix A. **AXFR must be served over TCP** — `dig ... AXFR` ignores `+udp` and a UDP-only stub produced no events.

```sh
python3 /tmp/opencode/dns_stub.py &   # see Appendix A
dig @127.0.0.1 -p 5353 lab.example AXFR +short
for i in $(seq 1 25); do
  dig @127.0.0.1 -p 5353 "host$i.lab.example" A +short >/dev/null 2>&1
done
```

Result: rule **2007** fired 3 times (severity 11) and rule **2008** once. All 25 NXDOMAIN events were stored with `dns.query_type=A`, `dns.response_code=NXDOMAIN`.

### 4.8 Host/account discovery and credential-file access

The commands below were really executed on the VM; their command lines were forwarded as audit-style Syslog records. The colon form (`host: kali user: ryuuen`) is intentional — the recon decoder rejects a line containing `=` inside the first 40 characters.

```sh
send_log() { logger -n 127.0.0.1 -P 514 -d --tag auditd "$1 host: kali user: ryuuen"; }
for cmd in "whoami" "id" "uname -a" "ip addr" "ss -tulpn" \
           "netstat -antp" "arp -a" "cat /etc/passwd"; do
  sh -c "$cmd" >/dev/null 2>&1 || true
  send_log "$cmd"
done
for cmd in "cat /etc/shadow" "grep -ri password /tmp/opencode" \
           "cat /home/ryuuen/.bash_history" \
           "cat /home/ryuuen/.ssh/id_rsa" \
           "cat /home/ryuuen/.aws/credentials"; do
  sh -c "$cmd" >/dev/null 2>&1 || true
  send_log "$cmd"
done
```

Result: **2005** and **5004** (discovery bursts), **1005**, **1007** (×3), **3003**, **3005**, **3006**, **3009** (credential access), plus a **9001** escalation.

### 4.9 Active Directory and SMB enumeration

Real tools were executed against localhost, and their process command lines were forwarded using the auditd `COMMAND=` shape so the process decoder picked them up.

```sh
send_audit() {
  logger -n 127.0.0.1 -P 514 -d --tag auditd \
    "type=EXECVE comm=\"$(echo "$1" | cut -d' ' -f1)\" user=ryuuen host=kali COMMAND=\"$1\""
}
timeout 10 ldapsearch -x -h 127.0.0.1 -b 'DC=lab,DC=example' >/dev/null 2>&1 || true
send_audit 'ldapsearch -x -h 127.0.0.1 -b DC=lab,DC=example'
timeout 10 enum4linux -n 127.0.0.1 >/dev/null 2>&1 || true
send_audit 'enum4linux -n 127.0.0.1'
timeout 10 smbclient -L //127.0.0.1 -N >/dev/null 2>&1 || true
send_audit 'smbclient -L //127.0.0.1 -N'
```

Result: **5001** (BloodHound/LDAP), **5005** (AD/domain enumeration), **5006** (×2, share enumeration).

### 4.10 Network port scan (Nmap)

```sh
nmap -sS -Pn -p 514,8000 127.0.0.1
```

Nmap reported both published ports open. **No alert was produced** — see limitation L1.

## 5. Results summary

| Metric | Value |
| --- | --- |
| Alerts before / after | 9 / 51 |
| New alerts | 42 |
| Distinct rules exercised | 24 |
| Critical alerts (severity ≥ 15) | 9 |
| Tactic coverage | Credential Access 18, Initial Access 9, Discovery 6, Reconnaissance 6, Multiple Tactics 3 |
| Source IPs in new alerts | `127.0.0.1`, `172.18.0.1`, `172.19.0.3`, `172.19.0.5`–`172.19.0.8` |
| Backend tests | `docker compose exec -T app pytest -q` → **42 passed in 18.82s** |

Rules that produced alerts: 1001, 1002, 1003, 1004, 1005, 1007, 2003, 2004, 2005, 2007, 2008, 3003, 3005, 3006, 3009, 4001, 4002, 4003, 4005, 5001, 5004, 5005, 5006, 9001.

## 6. Limitations and caveats

These are important when interpreting the results. A green alert is evidence that the **detection logic** works for the supplied telemetry; it is not always evidence that the **collection layer** works unattended.

- **L1 — No live firewall-scan detection.** Rules 2001 and 2002 require `[UFW BLOCK]` / `DROP` / `REJECT` syslog records. The session user is not root and passwordless sudo is unavailable, so UFW/iptables logging could not be enabled without risking the Docker-managed firewall rules. The real Nmap scan in 4.10 therefore produced no alert. These rules are covered by the backend unit suite, not by this live run.
- **L2 — No Windows endpoint.** Rules 3001/3002 (LSASS/SAM), 1006, 1008 (Kerberos), and 5002 (Event 5140 SMB share access) were not exercised end to end. The Windows Vector agent and Sysmon configuration exist in `agents/windows/`, but no Windows host is attached to this VM. They are covered by unit tests.
- **L3 — Manual telemetry forwarding for host, DNS, and AD/SMB tests.** The attack commands in 4.7–4.9 are real, but their logs were injected with `logger` / a local stub because auditd-to-Syslog forwarding and a real DNS server are not configured on the host. This validates normalization and correlation, not agent installation or OS log routing.
- **L4 — HTTP attacks hit the SIEM itself.** FastAPI access telemetry detects hostile paths, but there is no vulnerable web application behind the API. SQLi payloads returned HTTP 200 from the app's own route, which is why rule 4001 was escalated to critical. No application was exploited and no data was exfiltrated.
- **L5 — Source-IP fidelity.** Host-originated HTTP requests appear as the Docker gateway `172.18.0.1`, not as a real external client address. In production, agents and reverse proxies must send the trusted client-IP header; the SIEM cannot recover an address that was never forwarded (see `docs/system-overview.md`, section 4).
- **L6 — Encoded payload selectors.** Rules match the literal stored path. `%20` does not become a space, so `union select` was triggered via other literal indicators. A reverse proxy that decodes URLs before the SIEM sees them would change these results.
- **L7 — Alert multiplicity.** Sliding-window rules emit an alert each time a threshold/cooldown combination is reached. 1003 fired twice and 1001 six times during this run; the 42 alerts are rule firings, not 42 independent incidents.
- **L8 — No rate-limit or payload-size validation.** The tests did not flood `POST /api/v1/ingest`; HTTP access telemetry is published by middleware and does not consume the ingest key's rate-limit budget. The 429/413 behaviour remains covered only by tests.
- **L9 — Test credential hygiene.** A temporary admin API key was created for the run and stored outside the repository at `/tmp/opencode/siem_test_key.txt`. It should be revoked after review; no key value is recorded in this document.
- **L10 — Pre-existing persistence observation.** While reading the system, an older worker log showed a PostgreSQL `invalid byte sequence for encoding "UTF8": 0x00` failure on a batch of binary/raw syslog records. This run did not include binary payloads, so the issue was neither reproduced nor fixed here.
- **L11 — Clock representation.** Host tools reported local time (UTC-08:00) while the API stored UTC. All timestamps in this document are from the API and are UTC.

## 7. Cleanup performed

- The local DNS stub process was stopped.
- The four `stuff1`–`stuff4` attack containers were removed.
- The Compose lab services were left running so alerts remain reviewable.
- No repository source files were modified by the attack run; only events and alerts in Redis/PostgreSQL were added.
- To fully reset: `docker compose --profile lab stop ssh-test ssh-client` and remove the test API key from the `api_keys` table.

## Appendix A — DNS test stub

Saved as `/tmp/opencode/dns_stub.py` for the run. It is a test harness, not a production DNS server.

```python
import socket
import struct
import threading

TYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX",
         16: "TXT", 28: "AAAA", 252: "AXFR"}

def parse_query(data):
    if len(data) < 12 or struct.unpack("!H", data[4:6])[0] < 1:
        return None
    pos, labels = 12, []
    while pos < len(data):
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:
            pos += 2
            break
        labels.append(data[pos + 1:pos + 1 + length].decode("ascii", "replace"))
        pos += 1 + length
    if pos + 4 > len(data):
        return None
    qtype, _ = struct.unpack("!HH", data[pos:pos + 4])
    return data[:2], ".".join(labels), qtype, data[12:pos + 4]

syslog = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

def handle(data, addr, reply):
    parsed = parse_query(data)
    if not parsed:
        return
    tid, name, qtype, question = parsed
    type_name = TYPES.get(qtype, str(qtype))
    rcode = "REFUSED" if type_name == "AXFR" else "NXDOMAIN"
    syslog.sendto(
        f"client {addr[0]}#{addr[1]}: query: {name} IN {type_name} {rcode}".encode(),
        ("127.0.0.1", 514),
    )
    flags = 0x8185 if type_name == "AXFR" else 0x8183
    reply(tid + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + question)

def udp_loop():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 5353))
    while True:
        data, addr = sock.recvfrom(4096)
        handle(data, addr, lambda response: sock.sendto(response, addr))

def tcp_client(conn, addr):
    with conn:
        while True:
            header = conn.recv(2)
            if len(header) < 2:
                return
            length = struct.unpack("!H", header)[0]
            data = b""
            while len(data) < length:
                chunk = conn.recv(length - len(data))
                if not chunk:
                    return
                data += chunk
            handle(data, addr, lambda r: conn.sendall(struct.pack("!H", len(r)) + r))

def tcp_loop():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 5353))
    sock.listen(10)
    while True:
        conn, addr = sock.accept()
        threading.Thread(target=tcp_client, args=(conn, addr), daemon=True).start()

threading.Thread(target=udp_loop, daemon=True).start()
tcp_loop()
```
