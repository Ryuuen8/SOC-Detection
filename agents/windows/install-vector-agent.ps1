[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$SiemHost,
    [ValidateRange(1, 65535)][int]$SiemPort = 8000,
    [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$ApiKey,
    [string]$VectorInstallDir = 'C:\Program Files\Vector'
)

$ErrorActionPreference = 'Stop'
$configPath = 'C:\ProgramData\Vector\vector.yaml'
$dataPath = 'C:\ProgramData\Vector\data'
$binaryPath = Join-Path $VectorInstallDir 'bin\vector.exe'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell prompt (Run as Administrator).'
}

Write-Host "Checking SIEM at ${SiemHost}:$SiemPort ..."
$tcp = Test-NetConnection -ComputerName $SiemHost -Port $SiemPort -WarningAction SilentlyContinue
if (-not $tcp.TcpTestSucceeded) { throw "Cannot reach ${SiemHost}:$SiemPort. Check firewall, routing, and Docker port 8000 publishing." }
try { Invoke-WebRequest -Uri "http://${SiemHost}:$SiemPort/health" -TimeoutSec 8 -UseBasicParsing | Out-Null }
catch { throw "TCP is reachable but SIEM /health failed: $($_.Exception.Message)" }

$sysmon = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sysmon) {
    Write-Warning 'Sysmon is not installed. Install Sysmon and a suitable configuration (for example: sysmon64.exe -accepteula -i sysmonconfig.xml) to collect process creation (Event ID 1) and process access (Event ID 10).'
} else {
    Write-Host "Sysmon service found: $($sysmon.Name) ($($sysmon.Status))."
}

New-Item -ItemType Directory -Force -Path $VectorInstallDir, (Split-Path $binaryPath), (Split-Path $configPath), $dataPath | Out-Null
if (-not (Test-Path $binaryPath)) {
    $version = '0.62.0'
    $archive = Join-Path $env:TEMP "vector-$version-windows.zip"
    $extract = Join-Path $env:TEMP "vector-$version-windows"
    $uri = "https://install.datadoghq.com/vector/$version/vector-$version-x86_64-pc-windows-msvc.zip"
    Write-Host "Downloading Vector $version ..."
    Invoke-WebRequest -Uri $uri -OutFile $archive
    Expand-Archive -Path $archive -DestinationPath $extract -Force
    $candidate = Get-ChildItem -Path $extract -Filter vector.exe -Recurse | Select-Object -First 1
    if (-not $candidate) { throw 'The downloaded Vector archive did not contain vector.exe.' }
    Copy-Item -Path $candidate.FullName -Destination $binaryPath -Force
}

$template = Join-Path $PSScriptRoot 'vector.yaml'
if (-not (Test-Path $template)) { throw "Missing agent config template: $template" }
$config = Get-Content -Path $template -Raw
$config = $config.Replace('${SIEM_HOST}', $SiemHost).Replace('${SIEM_PORT}', [string]$SiemPort).Replace('${SIEM_API_KEY}', $ApiKey)
Set-Content -Path $configPath -Value $config -Encoding utf8
$acl = [System.Security.AccessControl.FileSecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$acl.SetOwner([System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new('S-1-5-18', 'FullControl', 'Allow'))
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new('S-1-5-32-544', 'FullControl', 'Allow'))
Set-Acl -Path $configPath -AclObject $acl

& $binaryPath validate --config $configPath
if ($LASTEXITCODE -ne 0) { throw "Vector config validation failed with exit code $LASTEXITCODE." }

$existing = Get-Service -Name Vector -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') { Stop-Service -Name Vector -Force }
    & $binaryPath service uninstall
    if ($LASTEXITCODE -ne 0) { throw 'Could not remove the previous Vector service registration.' }
}
& $binaryPath service install --config $configPath
if ($LASTEXITCODE -ne 0) { throw "Vector service registration failed with exit code $LASTEXITCODE." }
& sc.exe config Vector start= auto | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not configure the Vector service to start automatically.' }
Start-Service -Name Vector
Set-Service -Name Vector -StartupType Automatic

Write-Host 'Running a harmless local smoke command (whoami). Sysmon Event ID 1 should record it when Sysmon is configured.'
whoami.exe
if ((Get-Service -Name Vector).Status -ne 'Running') { throw 'Vector service did not remain running.' }
if ($sysmon) {
    $delivered = $false
    $eventsUri = "http://${SiemHost}:$SiemPort/api/v1/events?q=whoami&limit=20"
    for ($attempt = 0; $attempt -lt 30 -and -not $delivered; $attempt++) {
        Start-Sleep -Seconds 1
        try {
            $events = Invoke-RestMethod -Uri $eventsUri -Headers @{ 'X-API-Key' = $ApiKey } -TimeoutSec 5
            $delivered = @($events | Where-Object { $_.raw_log -match 'whoami' }).Count -gt 0
        } catch {
            # Event indexing is asynchronous; retry through the full smoke window.
        }
    }
    if ($delivered) { Write-Host 'End-to-end smoke event was found in the SIEM.' }
    else { Write-Warning 'Vector is running, but the whoami event was not found within 30 seconds. Check Vector logs, Sysmon Event ID 1, and SIEM connectivity.' }
} else {
    Write-Host 'Vector is running. Install Sysmon to complete an end-to-end process event check.'
}
Write-Host "Config: $configPath"
