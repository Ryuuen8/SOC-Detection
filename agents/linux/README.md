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
