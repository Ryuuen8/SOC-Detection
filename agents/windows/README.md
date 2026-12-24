# Windows Vector endpoint agent

This bundle collects Windows Security, Sysmon Operational, and Windows PowerShell events with Vector, normalizes them to the SIEM event shape, and sends them to `/api/v1/ingest`. The sink uses an on-disk 256 MB queue under `C:\ProgramData\Vector` so short collector outages do not discard events.

## Install on Windows 10/11 or Windows Server

1. In an elevated PowerShell window, install Sysmon from the official Sysinternals package with the included starter configuration. It logs process starts and file creates, plus process access to LSASS. Review and tune it to your endpoint policy before broad deployment. Example:

   ```powershell
   .\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
   ```

   Confirm that **Microsoft-Windows-Sysmon/Operational** appears in Event Viewer. Sysmon is needed for process creation (Event ID 1), process access (Event ID 10), and file creation (Event ID 11).

2. Copy this `agents\windows` directory to the endpoint. Run the installer in elevated PowerShell:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\install-vector-agent.ps1 -SiemHost 192.168.1.50 -SiemPort 8000 -ApiKey 'YOUR_INGEST_KEY'
   ```

   The script checks the SIEM health endpoint, installs Vector if its binary is absent, writes `C:\ProgramData\Vector\vector.yaml`, validates it, registers the Vector service, enables automatic startup, and starts the service. Treat the API key as a secret and restrict access to the configuration file.

3. Confirm the `Vector` service is running and inspect its service logs. Run `whoami` as the harmless process smoke command. When Sysmon Event ID 1 is enabled, it should appear in the SIEM shortly afterward. The installer validates agent startup; use the SIEM event search or alert view to confirm receipt.

## Check detections

Generate only approved test activity in a lab and confirm these event paths:

- Windows Security Event ID 4625 failures feed the existing brute force rules **1001** and **1002**.
- Sysmon Event ID 10 for access to `C:\Windows\System32\lsass.exe` with an access mask such as `0x1010` feeds LSASS detections. This checkout currently assigns that behavior to rules **1006** and **3001**.
- Three Windows Security Event ID 4769 records with `TicketEncryptionType` `0x17` feed Kerberoasting rule **1008**.
- Sysmon Event ID 1 with a BloodHound or SharpHound command line feeds the existing AD tooling rule **5001**.
- Sysmon Event ID 11 creating `C:\inetpub\wwwroot\shell.aspx` feeds web shell rule **4004**.

Rule numbering note: the requested mapping “3002 AD Enumeration” does not match the checked-in YAML. Here, 3002 is SAM registry hive export, and BloodHound/SharpHound detection is 5001. Rule 3001 also overlaps LSASS process access. The endpoint emits normalized fields matching the repository's current rules and preserves their existing IDs.

## Configuration and operations

The template uses Vector's native Windows Event Log source for Security, Sysmon, Windows PowerShell, and Microsoft-Windows-PowerShell/Operational (the operational channel used for PowerShell script block event 4104), followed by a VRL remap transform. It stores source checkpoints and the HTTP sink buffer under `C:\ProgramData\Vector\data`. The service runs as LocalSystem by default, allowing Security channel access and write access to this directory; the installer restricts the API key config file to LocalSystem and Administrators. The SIEM host must allow inbound TCP on the selected port (8000 by default); Docker Compose publishes port `8000` on the host. For remote or untrusted networks, terminate TLS in a trusted reverse proxy and configure the agent URI accordingly.

## Native SignalScope .NET 8 service

The `SignalScope.Agent` worker is a separate native service project. Enroll an agent using an
admin API key, then configure the returned one-time collector key in
`SignalScope.Agent\appsettings.json` (`ApiUrl`, `AgentId`, `ApiKey`,
`HeartbeatIntervalSeconds`, and `AllowActiveResponse`). Keep `AllowActiveResponse` false until
your endpoint response policy has been reviewed.

Build and register the service from an elevated PowerShell session:

```powershell
dotnet publish .\SignalScope.Agent\SignalScope.Agent.csproj -c Release -r win-x64 --self-contained false
sc.exe create SignalScopeAgent binPath= "`"$PWD\SignalScope.Agent\bin\Release\net8.0-windows\win-x64\publish\SignalScope.Agent.exe`"" start= auto
sc.exe start SignalScopeAgent
```

The worker watches Security and Sysmon Operational events, persists events to SQLite under
`C:\ProgramData\SignalScope`, sends inventory heartbeats, polls the effective configuration
using its returned ETag, and uploads buffered event batches. Without Sysmon, Security log
events remain available but Sysmon-specific process, network, file, process-access, and DNS
events will not be collected. The default dry-run validates and acknowledges allowlisted
actions without changing the firewall or terminating a process. Only enable active response
after approving the policy and service account permissions.
