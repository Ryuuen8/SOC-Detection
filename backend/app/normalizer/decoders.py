from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree

from app.schemas.events import SecurityEvent

_SSH_FAIL = re.compile(r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>[\da-fA-F:.]+)")
_SSH_SUCCESS = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\da-fA-F:.]+)", re.I)
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\da-fA-F:.]+)")
_PAM_FAIL = re.compile(r"authentication failure;.*?rhost=(?P<ip>\S+).*?user=(?P<user>\S+)")
_SSH_PATTERNS = (
    (_SSH_FAIL, "failure", "ssh_login_failure"),
    (_SSH_SUCCESS, "success", "ssh_login_success"),
    (_SSH_INVALID, "failure", "ssh_login_failure"),
    (_PAM_FAIL, "failure", "ssh_login_failure"),
)
_GENERIC = re.compile(r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,})\s+.*?(?:user|account)[=: ]+(?P<user>[\w.@\\-]+).*?(?P<result>failed|failure|denied|success|accepted)", re.I)
_SYSLOG_HOST = re.compile(r"^(?:<\d+>)?(?:[A-Z][a-z]{2}\s+\d+\s+[\d:]+\s+)?(?P<host>[\w.-]+)\s+sshd(?:\[\d+\])?:", re.I)
_FIREWALL_SRC = re.compile(r"\bSRC=(?P<value>[\da-fA-F:.]+)", re.I)
_FIREWALL_DST = re.compile(r"\bDST=(?P<value>[\da-fA-F:.]+)", re.I)
_FIREWALL_PORT = re.compile(r"\b(?:DPT|DPORT)=(?P<value>\d+)", re.I)
_FIREWALL_PROTO = re.compile(r"\bPROTO=(?P<value>TCP|UDP|ICMP)\b", re.I)
_FIREWALL_FLAGS = re.compile(r"\bFLAGS?=(?P<value>[A-Z0-9x, +]*)", re.I)
_ACCESS = re.compile(r'(?P<ip>[\da-fA-F:.]+) .*?"(?P<method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (?P<path>[^ ]+) [^"]+" (?P<status>\d{3})', re.I)
_RECON_COMMANDS = re.compile(r"(?i)(?:^|[ /])(?P<name>whoami|id|uname|cat|ip|ss|netstat|arp|nltest|net|bloodhound)(?:\s|$)")
_AUDITD_EXEC = re.compile(r"(?:^|\s)(?:type=EXECVE|COMMAND=|SYSCALL=execve|type=SYSCALL\b.*\bsyscall=(?:execve|59|221)\b)", re.I)
_SUDO_COMMAND = re.compile(r"\bCOMMAND=(?P<command>[^;\n]+)", re.I)
_SUDO_USER = re.compile(r"(?:^|\s)sudo:\s*(?P<user>[\w.@\\-]+)\s*:", re.I)
_DNS_QUERY = re.compile(r"(?:(?:client|from)\s+)?(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?:#\d+)?[^\n]*?query(?:\[(?P<bracket_type>[A-Z0-9]+)\])?:?\s*(?P<name>[\w.-]+)(?:\s+IN\s+)?(?P<type>AXFR|A|AAAA|TXT|MX|NS|PTR|SRV)?", re.I)
_DNSMASQ_QUERY = re.compile(r"query\[(?P<type>AXFR|A|AAAA|TXT|MX|NS|PTR|SRV)\]\s+(?P<name>[\w.-]+)\s+from\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3})", re.I)
_UNBOUND_QUERY = re.compile(r"\b(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s+(?P<name>[\w.-]+)\.?\s+(?P<type>AXFR|A|AAAA|TXT|MX|NS|PTR|SRV)\s+IN\b", re.I)
# CoreDNS log plugin: "127.0.0.1:54259 - 32414 \"A IN example.org. udp 41 false 512\" NOERROR qr,aa,rd 116 0.000144s"
_CORE_DNS_QUERY = re.compile(r"(?P<ip>[\da-fA-F:.]+):\d+\s+-\s+\d+\s+\"(?P<type>[A-Z]+)(?:\s+(?:IN|CH|HS))?\s+(?P<name>[^\s\"]+)[^\"]*\"\s+(?P<rcode>[A-Z][A-Z0-9]*)", re.I)


def _decode_firewall(raw: str) -> SecurityEvent | None:
    source = _FIREWALL_SRC.search(raw)
    destination = _FIREWALL_DST.search(raw)
    if not source or not destination or not re.search(r"\b(?:UFW\s+BLOCK|DROP|REJECT|BLOCK)\b", raw, re.I):
        return None
    port_match = _FIREWALL_PORT.search(raw)
    proto_match = _FIREWALL_PROTO.search(raw)
    protocol = proto_match.group("value").lower() if proto_match else None
    flags = None
    flag_match = _FIREWALL_FLAGS.search(raw)
    if flag_match:
        raw_flags = flag_match.group("value").strip().upper().replace("+", ",")
        if raw_flags.startswith("0X"):
            try:
                bits = int(raw_flags, 16)
            except ValueError:
                bits = -1
            names = [(bit, name) for bit, name in ((1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG"), (64, "ECE"), (128, "CWR")) if bits & bit]
            raw_flags = ",".join(name for _, name in names)
        if raw_flags == "0X00":
            raw_flags = "NULL"
        elif raw_flags != "NULL":
            tokens = [token for token in re.split(r"[,\s+]+", raw_flags) if token in {"SYN", "FIN", "ACK", "RST", "PSH", "URG", "ECE", "CWR", "XMAS", "NULL"}]
            raw_flags = "XMAS" if "XMAS" in tokens or {"FIN", "PSH", "URG"}.issubset(tokens) else ",".join(tokens)
        flags = raw_flags or "NULL"
    else:
        observed = [flag for flag in ("SYN", "FIN", "ACK", "RST", "PSH", "URG", "ECE", "CWR", "XMAS", "NULL") if re.search(rf"(?<![A-Z]){flag}(?![A-Z])", raw, re.I)]
        if "XMAS" in observed or {"FIN", "PSH", "URG"}.issubset(observed):
            flags = "XMAS"
        elif "NULL" in observed:
            flags = "NULL"
        elif observed:
            flags = ",".join(flag for flag in observed if flag not in {"XMAS", "NULL"})
        elif protocol == "tcp":
            flags = "NULL"
    return SecurityEvent(
        source={"ip": source.group("value")},
        destination={"ip": destination.group("value"), "port": int(port_match.group("value")) if port_match else None},
        network={"protocol": protocol, "tcp_flags": flags},
        **{"event.category": "network", "event.outcome": "blocked", "event.action": "firewall_drop"},
        raw_log=raw,
    )


def _decode_audit_process(raw: str) -> SecurityEvent | None:
    if not _AUDITD_EXEC.search(raw):
        return None
    arguments = []
    for match in re.finditer(r'\b(a\d+|comm|exe|COMMAND)=(?:"((?:\\.|[^"])*)"|(\S+))', raw, re.I):
        value = (match.group(2) if match.group(2) is not None else match.group(3)).replace('\\"', '"')
        # auditd writes non-printable argv values as hex. Decode only even-length
        # hex strings containing at least one letter, avoiding numeric argv values.
        if match.group(2) is None and len(value) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", value) and re.search(r"[a-fA-F]", value):
            try:
                value = bytes.fromhex(value).decode("utf-8", errors="replace")
            except ValueError:
                pass
        arguments.append((match.group(1), value))
    argv = sorted(
        ((key, value) for key, value in arguments if key.lower().startswith("a") and key[1:].isdigit()),
        key=lambda item: int(item[0][1:]),
    )
    command_line = " ".join(value for _, value in argv)
    if not command_line:
        match = re.search(r"\bCOMMAND=([^;]+)", raw, re.I)
        command_line = match.group(1).strip() if match else ""
    process_name = next((value for key, value in arguments if key.lower() == "a0"), "")
    if not process_name:
        process_name = next((value for key, value in arguments if key.lower() in {"comm", "exe"}), "")
    if process_name:
        process_name = process_name.rsplit("/", 1)[-1]
    host_match = re.search(r"^(?:<\d+>)?(?:[A-Z][a-z]{2}\s+\d+\s+[\d:]+\s+)?(?P<host>[\w.-]+)\s+", raw)
    user_match = re.search(r'\b(?:acct|user|username)="?(?P<value>[\w.@\\-]+)', raw, re.I)
    if not user_match:
        user_match = re.search(r"\b(?:auid|uid)=(?P<value>\d+)", raw, re.I)
    exe_match = re.search(r'\bexe="(?P<exe>[^"]+)"', raw, re.I)
    parent_pid = re.search(r"\bppid=(\d+)", raw, re.I)
    return SecurityEvent(
        host={"name": host_match.group("host") if host_match else None},
        user={"name": user_match.group("value") if user_match else None},
        process={"name": process_name or (command_line.split()[0].rsplit("/", 1)[-1] if command_line else None), "executable": exe_match.group("exe") if exe_match else None, "parent_pid": parent_pid.group(1) if parent_pid else None, "parent_name": re.search(r'\bparent_comm="([^"]+)"', raw, re.I).group(1) if re.search(r'\bparent_comm="([^"]+)"', raw, re.I) else None, "command_line": command_line or raw},
        **{"event.category": "process", "event.outcome": "unknown"},
        raw_log=raw,
    )


def _decode_audit_file(raw: str) -> SecurityEvent | None:
    if not re.search(r"\btype=PATH\b", raw, re.I):
        return None
    path_match = re.search(r'\bname="(?P<path>[^"]+)"', raw, re.I)
    exe_match = re.search(r'\bexe="(?P<exe>[^"]+)"', raw, re.I)
    comm_match = re.search(r'\bcomm="(?P<comm>[^"]+)"', raw, re.I)
    user_match = re.search(r'\b(?:acct|user|username)="?(?P<value>[\w.@\\-]+)', raw, re.I)
    if not path_match:
        return None
    path = path_match.group("path")
    executable = exe_match.group("exe") if exe_match else comm_match.group("comm") if comm_match else None
    command = f"{executable or ''} read {path}".strip()
    return SecurityEvent(
        host={"name": re.search(r"\bhost(?:name)?[=: ]+(\S+)", raw, re.I).group(1) if re.search(r"\bhost(?:name)?[=: ]+(\S+)", raw, re.I) else None},
        user={"name": user_match.group("value") if user_match else None},
        file={"path": path, "name": path.replace("\\", "/").rsplit("/", 1)[-1], "extension": ("." + path.replace("\\", "/").rsplit("/", 1)[-1].rsplit(".", 1)[-1] if "." in path.replace("\\", "/").rsplit("/", 1)[-1] else None)},
        process={"name": executable.rsplit("/", 1)[-1] if executable else None, "command_line": command, "object_name": path},
        **{"event.category": "process", "event.outcome": "unknown", "event.action": "file_access"},
        raw_log=raw,
    )


def _decode_sudo(raw: str) -> SecurityEvent | None:
    if not re.search(r"\bsudo(?:\[\d+\])?:", raw, re.I):
        return None
    user_match = _SUDO_USER.search(raw)
    pam_user = re.search(r"\buser=(?P<user>[\w.@\\-]+)", raw, re.I)
    user = user_match.group("user") if user_match else pam_user.group("user") if pam_user else None
    command_match = _SUDO_COMMAND.search(raw)
    failed = bool(re.search(r"authentication failure|not in sudoers|user NOT in sudoers", raw, re.I))
    if command_match:
        command = command_match.group("command").strip()
        return SecurityEvent(
            host={"name": re.search(r"^(?:<\d+>)?(?:[A-Z][a-z]{2}\s+\d+\s+[\d:]+\s+)?(?P<host>[\w.-]+)\s+", raw).group("host") if re.search(r"^(?:<\d+>)?(?:[A-Z][a-z]{2}\s+\d+\s+[\d:]+\s+)?(?P<host>[\w.-]+)\s+", raw) else None},
            user={"name": user},
            process={"name": "sudo", "executable": "/usr/bin/sudo", "command_line": f"sudo {command}"},
            **{"event.category": "process", "event.outcome": "failure" if failed else "success", "event.action": "sudo_command"},
            raw_log=raw,
        )
    if failed:
        return SecurityEvent(
            user={"name": user},
            **{"event.category": "authentication", "event.outcome": "failure", "event.action": "sudo_authentication_failure"},
            raw_log=raw,
        )
    return None


def _dt(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value / 1000 if value > 10_000_000_000 else value, timezone.utc)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def decode_windows_vector_event(data: dict[str, Any], raw: str) -> SecurityEvent | None:
    """Normalize Vector windows_event_log records, including the unremapped source shape."""
    event_data = data.get("event_data")
    channel = data.get("channel") or data.get("winlog", {}).get("channel") if isinstance(data.get("winlog"), dict) else data.get("channel")
    # Vector can emit the native fields at top level or under event_data.
    host_obj = data.get("host", {}) if isinstance(data.get("host"), dict) else {}
    native_code = str(data.get("EventID", data.get("event_id", data.get("event.code", ""))))
    sysmon_signature = native_code in {"1", "3", "11", "22"} and any(key in data for key in {"Image", "DestinationIp", "TargetFilename", "QueryName"})
    windows_signal = isinstance(event_data, dict) or bool(channel) or str(host_obj.get("os", data.get("host.os", ""))).lower() == "windows" or native_code == "4104" or sysmon_signature
    if not windows_signal:
        return None
    values = dict(event_data) if isinstance(event_data, dict) else {}
    values.update({key: value for key, value in data.items() if key not in {"event_data", "user_data"}})
    event = values.get("event") if isinstance(values.get("event"), dict) else {}
    code = str(values.get("event.code", event.get("code", values.get("event_id", values.get("EventID", "")))))
    if not code:
        return None
    # Preserve ECS-style pre-normalized input and adapt native Vector keys.
    system = data.get("system", {}) if isinstance(data.get("system"), dict) else {}
    values.setdefault("Computer", data.get("computer") or system.get("computer"))
    values.setdefault("timestamp", data.get("timestamp") or system.get("time_created"))
    values.setdefault("event.code", code)
    values.setdefault("event.outcome", "failure" if code == "4625" else "success")
    if isinstance(values.get("host"), dict):
        values.setdefault("host.name", values["host"].get("name"))
    values.setdefault("host.os", "windows")
    values.setdefault("winlog.channel", channel)
    if values.get("source.ip") in (None, ""):
        values["source.ip"] = values.get("IpAddress") or values.get("SourceAddress") or values.get("ClientAddress")
    ip = values.get("source.ip")
    if isinstance(ip, str):
        ip = ip.removeprefix("::ffff:")
        values["source.ip"] = ip if ip not in {"", "-", "127.0.0.1", "::1"} else None
    nested_user = values.get("user", {}) if isinstance(values.get("user"), dict) else {}
    values.setdefault("user.name", values.get("TargetUserName") or values.get("SubjectUserName") or values.get("User") or nested_user.get("name"))
    if code == "11":
        path = values.get("file.path") or values.get("TargetFilename")
        values.setdefault("file", {"path": path, "name": str(path).replace("\\", "/").rsplit("/", 1)[-1] if path else None})
        values["event.category"] = "file"
    elif code == "4104":
        process = values.get("process", {}) if isinstance(values.get("process"), dict) else {}
        process.setdefault("name", values.get("ProcessName") or "powershell.exe")
        process.setdefault("executable", values.get("Image") or values.get("ProcessName") or "powershell.exe")
        process.setdefault("parent_name", values.get("ParentImage"))
        process.setdefault("command_line", values.get("ScriptBlockText"))
        values["process"] = process
        values["event.category"] = "process"
    elif code in {"5140", "5145"}:
        values["event.category"] = "network"
        values["event.action"] = "smb_share_access"
    elif code == "3":
        values["event.category"] = "network"
        values["event.action"] = "network_connection"
        if values.get("source.ip") in (None, ""):
            values["source.ip"] = values.get("SourceIp")
        if values.get("destination.ip") in (None, ""):
            values["destination.ip"] = values.get("DestinationIp")
        if values.get("destination.port") in (None, ""):
            values["destination.port"] = values.get("DestinationPort")
        if values.get("network.protocol") in (None, ""):
            values["network.protocol"] = values.get("Protocol")
    elif code == "22":
        values["event.category"] = "dns"
        values["event.action"] = "dns_query"
        if values.get("dns.query_name") in (None, ""):
            values["dns.query_name"] = values.get("QueryName")
        if values.get("dns.query_type") in (None, ""):
            values["dns.query_type"] = values.get("QueryType")
        if values.get("dns.response_code") in (None, ""):
            values["dns.response_code"] = values.get("QueryStatus")
    elif code in {"4624", "4625", "4768", "4769"}:
        values["event.category"] = "authentication"
    elif code in {"1102", "104"}:
        values["event.category"] = "process" if code == "1102" else "system"
    elif code == "4672":
        values["event.category"] = "authentication"
    elif code in {"1", "10", "4688"}:
        values["event.category"] = "process"
    elif code == "11":
        values["event.category"] = "file"
    elif code == "13":
        values["event.category"] = "registry"
        values["registry"] = {"target_object": values.get("TargetObject"), "details": values.get("Details")}
    elif code in {"4698", "4720", "7045"}:
        values["event.category"] = "process"
    if "winlog" not in values:
        values["winlog"] = {
            "channel": channel,
            "ticket_encryption_type": values.get("TicketEncryptionType"),
            "service_name": values.get("ServiceName"),
            "share_name": values.get("ShareName"),
        }
    return _from_mapping(values, raw)


def _from_mapping(data: dict[str, Any], raw: str) -> SecurityEvent:
    code = str(data.get("event.code", data.get("event_id", data.get("EventID", data.get("event_id", "")))))
    # Windows event payloads commonly put EventID in nested System XML-derived data.
    if code in {"4625", "4624"}:
        failure = code == "4625"
        package = data.get("AuthenticationPackageName", data.get("authentication_package", data.get("PackageName")))
        return SecurityEvent(timestamp=_dt(data.get("timestamp", data.get("TimeCreated"))), host={"name": data.get("host.name", data.get("Computer", data.get("host", {}).get("name") if isinstance(data.get("host"), dict) else None)), "os": "windows"}, source={"ip": data.get("source.ip", data.get("IpAddress", data.get("SourceNetworkAddress")))}, user={"name": data.get("user.name", data.get("TargetUserName", data.get("AccountName")))}, **{"event.category": "authentication", "event.outcome": data.get("event.outcome", "failure" if failure else "success"), "event.code": code, "event.action": "logon_failure" if failure else "logon_success"}, logon_type=str(data.get("LogonType", data.get("logon_type", ""))) or None, labels={"authentication_package": package}, winlog={"channel": data.get("channel", data.get("winlog.channel"))}, raw_log=data.get("raw_log", raw))
    if code == "4672":
        raw_privileges = data.get("PrivilegeList", data.get("privileges", []))
        privileges = raw_privileges if isinstance(raw_privileges, list) else re.findall(r"Se[A-Za-z0-9]+Privilege", str(raw_privileges))
        nested_host = data.get("host", {}) if isinstance(data.get("host"), dict) else {}
        nested_user = data.get("user", {}) if isinstance(data.get("user"), dict) else {}
        return SecurityEvent(timestamp=_dt(data.get("timestamp", data.get("TimeCreated"))), host={"name": data.get("host.name", nested_host.get("name", data.get("Computer"))), "os": "windows"}, user={"name": data.get("user.name", nested_user.get("name", data.get("SubjectUserName", data.get("TargetUserName"))))}, **{"event.category": "authentication", "event.outcome": "success", "event.code": code, "event.action": "special_privileges_assigned"}, winlog={"channel": data.get("channel", data.get("winlog.channel")), "privileges": privileges}, raw_log=data.get("raw_log", raw))
    if code in {"1102", "104"}:
        nested_host = data.get("host", {}) if isinstance(data.get("host"), dict) else {}
        nested_user = data.get("user", {}) if isinstance(data.get("user"), dict) else {}
        category = "process" if code == "1102" else "system"
        return SecurityEvent(timestamp=_dt(data.get("timestamp", data.get("TimeCreated"))), host={"name": data.get("host.name", nested_host.get("name", data.get("Computer"))), "os": "windows"}, user={"name": data.get("user.name", nested_user.get("name", data.get("SubjectUserName", data.get("User", data.get("TargetUserName")))))}, **{"event.category": category, "event.outcome": "success", "event.code": code, "event.action": "security_log_cleared" if code == "1102" else "system_log_cleared"}, winlog={"channel": data.get("channel", data.get("winlog.channel"))}, raw_log=data.get("raw_log", raw))
    if code in {"4768", "4769"}:
        source_ip = data.get("source.ip", data.get("IpAddress", data.get("ClientAddress")))
        source_labels = dict(data.get("labels", {})) if isinstance(data.get("labels"), dict) else {}
        source_winlog = data.get("winlog", {}) if isinstance(data.get("winlog"), dict) else {}
        source_labels.setdefault("ticket_encryption_type", data.get("winlog.ticket_encryption_type", source_winlog.get("ticket_encryption_type")))
        source_labels.setdefault("service_name", data.get("winlog.service_name", source_winlog.get("service_name")))
        source_labels.setdefault("pre_auth_type", source_winlog.get("pre_auth_type"))
        nested_host = data.get("host", {}) if isinstance(data.get("host"), dict) else {}
        nested_user = data.get("user", {}) if isinstance(data.get("user"), dict) else {}
        return SecurityEvent(timestamp=_dt(data.get("timestamp", data.get("TimeCreated"))), host={"name": data.get("host.name", nested_host.get("name", data.get("Computer"))), "os": "windows"}, source={"ip": source_ip}, user={"name": data.get("user.name", nested_user.get("name", data.get("TargetUserName", data.get("AccountName"))))}, **{"event.category": "authentication", "event.outcome": data.get("event.outcome", "success"), "event.code": code, "event.action": "kerberos_tgs_request" if code == "4769" else "kerberos_asrep_request"}, winlog={"channel": data.get("channel", data.get("winlog.channel")), "ticket_encryption_type": str(data.get("TicketEncryptionType", data.get("ticket_encryption_type", source_labels.get("ticket_encryption_type", "")))), "service_name": data.get("ServiceName", data.get("service_name", source_labels.get("service_name", "")))}, labels={"ticket_encryption_type": str(data.get("TicketEncryptionType", data.get("ticket_encryption_type", source_labels.get("ticket_encryption_type", "")))), "pre_auth_type": str(data.get("PreAuthType", data.get("pre_auth_type", source_labels.get("pre_auth_type", "")))), "service_name": data.get("ServiceName", data.get("service_name", source_labels.get("service_name", "")))}, raw_log=data.get("raw_log", raw))
    if code in {"5140", "5145"}:
        share = data.get("ShareName", data.get("share_name", data.get("ShareLocalPath")))
        target = data.get("RelativeTargetName", data.get("TargetName", data.get("file.path")))
        nested_user = data.get("user", {}) if isinstance(data.get("user"), dict) else {}
        return SecurityEvent(timestamp=_dt(data.get("timestamp", data.get("TimeCreated"))), host={"name": data.get("host.name", data.get("Computer")), "os": "windows"}, source={"ip": data.get("source.ip", data.get("IpAddress", data.get("SourceAddress", data.get("SourceNetworkAddress"))))}, user={"name": data.get("user.name", data.get("SubjectUserName", data.get("AccountName", nested_user.get("name"))))}, file={"path": data.get("file.path", target or share), "name": str(target or share).replace("\\", "/").rsplit("/", 1)[-1] if target or share else None}, **{"event.category": "network", "event.outcome": data.get("event.outcome", "success"), "event.code": code, "event.action": "smb_share_access"}, winlog={"channel": data.get("channel", data.get("winlog.channel")), "share_name": share}, labels={"share_name": share, "share_target": target}, raw_log=data.get("raw_log", raw))
    if code in {"1", "10"} and (data.get("Image") or data.get("TargetImage") or data.get("CommandLine")):
        target = data.get("TargetImage") or data.get("Image")
        source_image = data.get("SourceImage") or data.get("Image") or target
        source_name = str(source_image).replace("\\", "/").rsplit("/", 1)[-1]
        return SecurityEvent(timestamp=_dt(data.get("timestamp", data.get("TimeCreated"))), host={"name": data.get("host.name", data.get("Computer")), "os": "windows"}, source={"ip": data.get("source.ip", data.get("IpAddress"))}, user={"name": data.get("user.name", data.get("User", data.get("SubjectUserName")))}, process={"name": source_name, "executable": source_image, "command_line": data.get("CommandLine"), "target_name": data.get("TargetImage"), "target_image": data.get("TargetImage"), "access_mask": data.get("GrantedAccess"), "granted_access": data.get("GrantedAccess"), "parent_name": data.get("ParentImage"), "object_name": data.get("TargetObject")}, **{"event.category": "process", "event.outcome": data.get("event.outcome", "success"), "event.code": code, "event.action": "process_access" if code == "10" else "process_creation"}, winlog={"channel": data.get("channel", data.get("winlog.channel"))}, raw_log=data.get("raw_log", raw))
    if code in {"11", "13", "4698", "4720", "7045"}:
        category = "file" if code == "11" else "registry" if code == "13" else "process"
        target_object = data.get("TargetObject", data.get("registry.target_object"))
        details = data.get("Details", data.get("registry.details"))
        path = data.get("TargetFilename", data.get("file.path")) if code == "11" else None
        return SecurityEvent(timestamp=_dt(data.get("timestamp", data.get("TimeCreated"))), host={"name": data.get("host.name", data.get("Computer")), "os": "windows"}, user={"name": data.get("user.name", data.get("TargetUserName", data.get("SubjectUserName", data.get("AccountName"))))}, file={"path": path, "name": str(path).replace("\\", "/").rsplit("/", 1)[-1] if path else None}, registry={"target_object": target_object, "details": details}, process={"name": data.get("process.name", data.get("Image", data.get("ServiceName"))), "executable": data.get("Image"), "command_line": data.get("CommandLine"), "object_name": target_object}, **{"event.category": category, "event.outcome": data.get("event.outcome", "success"), "event.code": code, "event.action": {"11": "file_creation", "13": "registry_value_set", "4698": "scheduled_task_created", "4720": "user_account_created", "7045": "service_installed"}[code]}, winlog={"channel": data.get("channel", data.get("winlog.channel"))}, raw_log=data.get("raw_log", raw))
    event = data.get("event", {}) if isinstance(data.get("event"), dict) else {}
    host = data.get("host", {}) if isinstance(data.get("host"), dict) else {}
    source = data.get("source", {}) if isinstance(data.get("source"), dict) else {}
    user = data.get("user", {}) if isinstance(data.get("user"), dict) else {}
    outcome = data.get("event.outcome", event.get("outcome", data.get("outcome")))
    status = str(data.get("status", data.get("status_code", "")))
    if outcome is None:
        outcome = "failure" if status in {"401", "403"} or str(data.get("action", "")).lower() in {"login_failed", "authentication_failure"} else "success" if status.startswith("2") else "unknown"
    if outcome not in {"failure", "success", "unknown"}:
        outcome = "unknown"
    dest = data.get("destination", {}) if isinstance(data.get("destination"), dict) else {}
    net = data.get("network", {}) if isinstance(data.get("network"), dict) else {}
    http = data.get("http", {}) if isinstance(data.get("http"), dict) else {}
    process = data.get("process", {}) if isinstance(data.get("process"), dict) else {}
    dns = data.get("dns", {}) if isinstance(data.get("dns"), dict) else {}
    dns_question = dns.get("question", {}) if isinstance(dns.get("question"), dict) else {}
    client = data.get("client", {}) if isinstance(data.get("client"), dict) else {}
    request = data.get("request", {}) if isinstance(data.get("request"), dict) else {}
    file_data = data.get("file", {}) if isinstance(data.get("file"), dict) else {}
    response = data.get("response", {}) if isinstance(data.get("response"), dict) else {}
    category = data.get("event.category", event.get("category", data.get("category", "authentication")))
    file_path = data.get("file.path", file_data.get("path", data.get("path") if str(category).lower() == "file" else None))
    status_value = data.get("http.status_code", http.get("status_code", response.get("status_code", data.get("status_code", status))))
    http_method = data.get("http.method", http.get("method", request.get("method", data.get("method"))))
    http_path = data.get("http.path", http.get("path", request.get("path", data.get("path"))))
    if http_path and request.get("query_string") and "?" not in str(http_path):
        http_path = f"{http_path}?{str(request['query_string']).lstrip('?')}"
    normalized_file_path = str(file_path).replace("\\", "/") if file_path else ""
    file_name = normalized_file_path.rsplit("/", 1)[-1] if normalized_file_path else None
    process_command = data.get("process.command_line", process.get("command_line", data.get("command_line", data.get("cmdline", data.get("CommandLine")))))
    if "http" in data or "http" in event or http_method is not None or http_path is not None or status_value not in (None, ""):
        category = "web"
    if "dns" in data or dns.get("query_name") or dns_question.get("name") or data.get("query_name") or data.get("query"):
        category = "dns"
    if "process" in data or data.get("process.name") or process_command or data.get("CommandLine"):
        category = "process"
    if file_path is not None or str(category).lower() == "file":
        category = "file"
    event_outcome = data.get("event.outcome", event.get("outcome", outcome))
    action_value = data.get("event.action", event.get("action", data.get("action")))
    if str(event_outcome).lower() == "blocked" or str(action_value).upper() in {"DROP", "REJECT", "BLOCK"}:
        category = "network"
        event_outcome = "blocked"
    try: status_code = int(status_value) if status_value not in (None, "") else None
    except (TypeError, ValueError): status_code = None
    try: port = int(data.get("destination.port", dest.get("port", data.get("dst_port", data.get("dport"))))) if data.get("destination.port", dest.get("port", data.get("dst_port", data.get("dport")))) not in (None, "") else None
    except (TypeError, ValueError): port = None
    original_process_name = data.get("process.name", process.get("name", data.get("Image", data.get("ProcessName"))))
    process_name = original_process_name
    if process_name and ("/" in str(process_name) or "\\" in str(process_name)):
        process_name = re.split(r"[/\\]", str(process_name))[-1]
    normalized = SecurityEvent(
        event_id=str(data.get("event_id", data.get("id", ""))) or __import__("uuid").uuid4().hex,
        timestamp=_dt(data.get("timestamp", data.get("@timestamp"))),
        host={"name": data.get("host.name", host.get("name", data.get("hostname", data.get("host_name", data.get("Computer"))))), "os": data.get("host.os", host.get("os", data.get("os")))},
        source={"ip": data.get("source.ip", source.get("ip", client.get("ip", data.get("remote_addr", data.get("src_ip", data.get("source_ip"))))))},
        destination={"ip": data.get("destination.ip", dest.get("ip", data.get("dst_ip", data.get("destination_ip")))), "port": port},
        network={"protocol": data.get("network.protocol", net.get("protocol", data.get("protocol"))), "tcp_flags": data.get("network.tcp_flags", net.get("tcp_flags", data.get("tcp_flags"))), "bytes": data.get("network.bytes", net.get("bytes")), "bytes_sent": data.get("network.bytes_sent", net.get("bytes_sent"))},
        dns={
            "query_name": data.get("dns.question.name", dns_question.get("name", data.get("dns.query_name", dns.get("query_name", data.get("query_name", data.get("query")))))),
            "query_type": data.get("dns.question.type", dns_question.get("type", data.get("dns.query_type", dns.get("query_type", data.get("query_type", data.get("qtype")))))),
            "response_code": data.get("dns.response_code", dns.get("response_code", data.get("response_code", data.get("rcode")))),
        },
        http={"method": http_method, "path": http_path, "status_code": status_code, "user_agent": data.get("http.user_agent", http.get("user_agent", data.get("user_agent"))), "request_body": data.get("http.request_body", http.get("request_body", request.get("body", data.get("request_body"))))},
        file={"path": file_path, "name": data.get("file.name", file_data.get("name", file_name)), "extension": data.get("file.extension", file_data.get("extension", ("." + file_name.rsplit(".", 1)[-1] if file_name and "." in file_name else None)))},
        registry={"target_object": data.get("registry.target_object", (data.get("registry", {}) if isinstance(data.get("registry"), dict) else {}).get("target_object", data.get("TargetObject"))), "details": data.get("registry.details", (data.get("registry", {}) if isinstance(data.get("registry"), dict) else {}).get("details", data.get("Details")))},
        process={
            "name": process_name,
            "executable": data.get("process.executable", process.get("executable", data.get("Image", data.get("exe", original_process_name if original_process_name and ("/" in str(original_process_name) or "\\" in str(original_process_name)) else None)))),
            "command_line": process_command,
            "target_name": data.get("process.target_name", process.get("target_name", data.get("TargetImage"))),
            "access_mask": data.get("process.access_mask", process.get("access_mask", process.get("granted_access", data.get("GrantedAccess")))),
            "object_name": data.get("process.object_name", process.get("object_name", data.get("TargetObject"))),
            "parent_name": data.get("process.parent_name", process.get("parent_name", data.get("ParentImage"))),
            "parent_pid": data.get("process.parent_pid", process.get("parent_pid", data.get("ppid"))),
            "target_image": data.get("process.target_image", process.get("target_image", data.get("TargetImage"))),
            "granted_access": data.get("process.granted_access", process.get("granted_access", data.get("GrantedAccess"))),
        },
        winlog={"channel": data.get("winlog.channel", (data.get("winlog", {}) if isinstance(data.get("winlog"), dict) else {}).get("channel", data.get("channel"))), "ticket_encryption_type": data.get("winlog.ticket_encryption_type", (data.get("winlog", {}) if isinstance(data.get("winlog"), dict) else {}).get("ticket_encryption_type", data.get("TicketEncryptionType", data.get("ticket_encryption_type")))), "service_name": data.get("winlog.service_name", (data.get("winlog", {}) if isinstance(data.get("winlog"), dict) else {}).get("service_name", data.get("ServiceName", data.get("service_name")))), "share_name": data.get("winlog.share_name", (data.get("winlog", {}) if isinstance(data.get("winlog"), dict) else {}).get("share_name", data.get("ShareName", data.get("share_name")))), "privileges": data.get("winlog.privileges", (data.get("winlog", {}) if isinstance(data.get("winlog"), dict) else {}).get("privileges", data.get("PrivilegeList", [])))},
        user={"name": data.get("user.name", user.get("name", data.get("username", data.get("user_name", data.get("User", data.get("SubjectUserName"))))))},
        **{"event.category": category, "event.outcome": event_outcome, "event.action": action_value, "event.code": code or None},
        raw_log=data.get("raw_log", raw),
        labels=data.get("labels", {}),
    )
    return normalized


def decode_event(payload: str | bytes | dict[str, Any]) -> SecurityEvent:
    raw = payload.decode(errors="replace") if isinstance(payload, bytes) else payload if isinstance(payload, str) else json.dumps(payload, default=str)
    if isinstance(payload, dict):
        data = payload
    else:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                data = parsed
            else:
                data = {}
        except (ValueError, TypeError):
            data = {}
    if data:
        windows = decode_windows_vector_event(data, raw)
        if windows is not None:
            return windows
        # Linux Vector events deliberately carry the original line and a source hint.
        # Keep parsing on the server so journal, syslog, and file inputs share one decoder.
        raw_line = data.get("raw_log")
        source_type = str(data.get("source_type", "")).lower()
        if isinstance(raw_line, str) and raw_line.strip() and source_type in {"sshd", "ufw", "web", "dns", "auditd", "syslog"}:
            decoded = decode_event(raw_line)
            if decoded.event_category != "authentication" or source_type == "sshd":
                host = data.get("host") if isinstance(data.get("host"), dict) else {}
                if host.get("name"):
                    decoded.host.name = host["name"]
                decoded.host.os = host.get("os", "linux")
                decoded.raw_log = raw_line
                return decoded
        return _from_mapping(data, raw)
    firewall = _decode_firewall(raw)
    if firewall:
        return firewall
    dns_match = _DNSMASQ_QUERY.search(raw) or _DNS_QUERY.search(raw) or _UNBOUND_QUERY.search(raw)
    if dns_match:
        group = dns_match.groupdict()
        response = next((code for code in ("NXDOMAIN", "NOERROR", "REFUSED") if re.search(rf"\b{code}\b", raw, re.I)), None)
        return SecurityEvent(source={"ip": group.get("ip")}, dns={"query_name": group.get("name"), "query_type": group.get("type") or group.get("bracket_type"), "response_code": response}, network={"protocol": "udp"}, **{"event.category": "dns", "event.outcome": "failure" if response in {"NXDOMAIN", "REFUSED"} else "unknown", "event.action": "dns_query"}, raw_log=raw)
    core_dns = _CORE_DNS_QUERY.search(raw)
    if core_dns:
        group = core_dns.groupdict()
        response = group["rcode"].upper()
        return SecurityEvent(source={"ip": group["ip"]}, dns={"query_name": group["name"], "query_type": group["type"].upper(), "response_code": response}, network={"protocol": "udp"}, **{"event.category": "dns", "event.outcome": "failure" if response in {"NXDOMAIN", "REFUSED", "SERVFAIL"} else "unknown", "event.action": "dns_query"}, raw_log=raw)
    access = _ACCESS.search(raw)
    if access:
        g = access.groupdict()
        ua = re.search(r'"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ ]+ [^"]+" \d{3} \S+ "[^"]*" "(?P<ua>[^"]*)"', raw, re.I)
        return SecurityEvent(source={"ip": g["ip"]}, http={"method": g["method"].upper(), "path": g["path"], "status_code": int(g["status"]), "user_agent": ua.group("ua") if ua else None}, **{"event.category": "web", "event.outcome": "failure" if g["status"] in {"401", "403", "404"} else "unknown"}, raw_log=raw)
    sudo = _decode_sudo(raw)
    if sudo:
        return sudo
    audit_process = _decode_audit_process(raw)
    if audit_process:
        return audit_process
    audit_file = _decode_audit_file(raw)
    if audit_file:
        return audit_file
    cmd = raw.strip()
    command = _RECON_COMMANDS.search(cmd)
    if command and ("=" not in cmd[:40] or "COMMAND=" in cmd):
        host_match = re.search(r"\bhost(?:name)?[=: ]+(\S+)", raw, re.I)
        user_match = re.search(r"\buser(?:name)?[=: ]+(\S+)", raw, re.I)
        executable = command.group("name")
        return SecurityEvent(host={"name": host_match.group(1) if host_match else None}, user={"name": user_match.group(1) if user_match else None}, process={"name": executable, "command_line": cmd}, **{"event.category": "process", "event.outcome": "unknown"}, raw_log=raw)
    # Windows XML event records, including EventData Data Name attributes.
    if "<Event" in raw:
        try:
            root = ElementTree.fromstring(raw)
            values: dict[str, Any] = {}
            for node in root.iter():
                tag = node.tag.rsplit("}", 1)[-1]
                if tag == "EventID": values["event.code"] = (node.text or "").strip()
                elif tag == "Computer": values["Computer"] = node.text
                elif tag == "TimeCreated": values["timestamp"] = node.attrib.get("SystemTime")
                elif tag == "Data": values[node.attrib.get("Name", "")] = node.text
            return _from_mapping(values, raw)
        except (ParseError, ValueError):
            pass
    for regex, outcome, action in _SSH_PATTERNS:
        match = regex.search(raw)
        if match:
            g = match.groupdict()
            host = _SYSLOG_HOST.search(raw)
            return SecurityEvent(host={"name": host.group("host") if host else None, "os": "linux"}, source={"ip": g.get("ip")}, user={"name": g.get("user")}, **{"event.category": "authentication", "event.outcome": outcome, "event.action": action}, raw_log=raw)
    match = _GENERIC.search(raw)
    if match:
        g = match.groupdict()
        return SecurityEvent(source={"ip": g["ip"]}, user={"name": g["user"]}, **{"event.category": "authentication", "event.outcome": "success" if g["result"].lower() in {"success", "accepted"} else "failure"}, raw_log=raw)
    return SecurityEvent(raw_log=raw)
