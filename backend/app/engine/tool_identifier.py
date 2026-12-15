"""Deterministic attribution of the tool or utility represented by an event."""

from __future__ import annotations

import re
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import unquote, unquote_plus

from app.schemas.events import SecurityEvent


def _basename(value: str | None) -> str:
    if not value:
        return ""
    token = value.strip().strip('"\'')
    # Process names are normally basenames, but vector and audit records can
    # provide a complete executable path.
    return PureWindowsPath(token).name or PurePosixPath(token).name


def _has(text: str, *patterns: str) -> bool:
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in patterns)


def identify_tool(event: SecurityEvent) -> str:
    """Return a stable tool label, falling back to the normalized binary name."""
    if event.event_category == "agent":
        return "agent-heartbeat-monitor"
    user_agent = event.http.user_agent or ""
    process_name = _basename(event.process.name or event.process.executable)
    command_line = event.process.command_line or ""
    dns_name = event.dns.query_name or ""
    text = " ".join((process_name, command_line))
    all_text = " ".join((user_agent, text, dns_name))

    # HTTP clients can mask their process name, so honor a specific UA first.
    web_tools = (
        (r"\bsqlmap(?:/|\b)", "sqlmap"), (r"\bffuf(?:/|\b)", "ffuf"),
        (r"\bgobuster(?:/|\b)", "gobuster"), (r"\bdirb(?:/|\b)", "dirb"),
        (r"\bnikto(?:/|\b)", "nikto"), (r"\bwfuzz(?:/|\b)", "wfuzz"),
        (r"\bnuclei(?:/|\b)", "nuclei"), (r"\bnmap(?:/|\b)", "nmap"),
        (r"\bmasscan(?:/|\b)", "masscan"), (r"\b(?:owasp\s+)?zap(?:roxy)?(?:/|\b)", "OWASP ZAP"),
        (r"\bburp(?:\s+suite)?(?:/|\b)", "Burp Suite"),
        (r"\bacunetix(?:/|\b)", "Acunetix"), (r"\barachni(?:/|\b)", "Arachni"),
        (r"\bw3af(?:/|\b)", "w3af"), (r"\bnessus(?:/|\b)", "Nessus"),
        (r"\bopenvas(?:/|\b)", "OpenVAS"),
    )
    for pattern, label in web_tools:
        if _has(user_agent, pattern):
            return label

    # Encoded SQLmap-like payloads can arrive with a browser/random User-Agent.
    # Attribute the observed behavior, but do not claim a specific executable.
    if event.event_category == "web":
        uri = event.http.path or ""
        for _ in range(2):
            uri = unquote_plus(unquote(uri))
        if _has(uri, r"raise_error\s*\(", r"exp\s*\(~\s*\(\s*select", r"extractvalue\s*\(", r"updatexml\s*\(", r"information_schema", r"union(?:\s|%20|\+)all?(?:\s|%20|\+)select", r"(?:'|%27)\s*or\s*(?:'|%27)?1=1", r"pg_sleep\s*\(", r"sleep\s*\("):
            return "SQLi probe (tool unconfirmed)"
        if event.http.status_code in {401, 403, 404} and uri:
            return "Directory scanner (tool unconfirmed)"

    aliases = (
        ((r"\bsqlmap\b",), "sqlmap"), ((r"\bffuf\b",), "ffuf"),
        ((r"\bgobuster\b",), "gobuster"), ((r"\bdirb\b",), "dirb"),
        ((r"\bnikto\b",), "nikto"), ((r"\bwfuzz\b",), "wfuzz"),
        ((r"\bnuclei\b",), "nuclei"), ((r"\bnmap\b",), "nmap"),
        ((r"\bmasscan\b",), "masscan"), ((r"\bhydra\b",), "hydra"),
        ((r"\bmedusa\b",), "medusa"), ((r"\bmimikatz\b",), "mimikatz"),
        ((r"\bsekurlsa(?:::|\b)",), "sekurlsa"),
        ((r"\bbloodhound\b", r"\binvoke-bloodhound\b"), "BloodHound"),
        ((r"\bsharphound(?:\.exe)?\b",), "SharpHound"),
        ((r"\blinpeas(?:\.sh)?\b",), "linpeas"), ((r"\bwinpeas(?:\.exe)?\b",), "winpeas"),
        ((r"\bseatbelt(?:\.exe)?\b",), "Seatbelt"),
        ((r"\bwmiexec(?:\.py)?\b",), "impacket-wmiexec"),
        ((r"\bsmbexec(?:\.py)?\b",), "impacket-smbexec"),
        ((r"\batexec(?:\.py)?\b",), "impacket-atexec"),
        ((r"\bsecretsdump(?:\.py)?\b",), "impacket-secretsdump"),
        ((r"\bpsexec\.py\b",), "impacket-psexec"),
        ((r"\b(?:crackmapexec|cme)\b",), "crackmapexec"),
        ((r"\b(?:netexec|nxc)\b",), "netexec"),
        ((r"\bevil-winrm\b",), "evil-winrm"),
        ((r"\bpsexec(?:64)?(?:\.exe)?\b",), "psexec"),
        ((r"\bxfreerdp(?:3)?\b",), "xfreerdp"),
        ((r"\bchisel(?:\.exe)?\b",), "chisel"), ((r"\bngrok(?:\.exe)?\b",), "ngrok"),
        ((r"\bcloudflared(?:\.exe)?\b", r"\.trycloudflare\.com\b"), "cloudflared"),
        ((r"\b(?:frpc|frps|frp)\b",), "frp"), ((r"\bligolo-ng\b",), "ligolo-ng"),
        ((r"\bsocat\b",), "socat"), ((r"\brclone\b",), "rclone"),
        ((r"\bcurl(?:\.exe)?\b",), "curl"), ((r"\bwget(?:\.exe)?\b",), "wget"),
        ((r"\bscp(?:\.exe)?\b",), "scp"), ((r"\brsync\b",), "rsync"),
        ((r"\bcertreq(?:\.exe)?\b",), "certreq"), ((r"\bbitsadmin(?:\.exe)?\b",), "bitsadmin"),
        ((r"\bgodpotato(?:\.exe)?\b",), "GodPotato"),
        ((r"\bprintspoofer(?:\.exe)?\b",), "PrintSpoofer"),
        ((r"\bjuicypotato(?:\.exe)?\b",), "JuicyPotato"),
        ((r"\bfodhelper(?:\.exe)?\b",), "fodhelper"), ((r"\bnsenter\b",), "nsenter"),
        ((r"\bwevtutil(?:\.exe)?\b",), "wevtutil"),
        ((r"\bvssadmin(?:\.exe)?\b",), "vssadmin"), ((r"\bbcdedit(?:\.exe)?\b",), "bcdedit"),
        ((r"\bopenssl(?:\.exe)?\b",), "openssl"), ((r"\bgpg2?(?:\.exe)?\b",), "gpg"),
        ((r"\bdd\b",), "dd"), ((r"\bshred\b",), "shred"), ((r"\bcipher(?:\.exe)?\b",), "cipher"),
    )
    for patterns, label in aliases:
        if _has(all_text, *patterns):
            return label

    basename = _basename(process_name)
    if event.event_code in {"1", "10", "4688"} and basename:
        return basename
    return basename or "unknown/native-shell"
