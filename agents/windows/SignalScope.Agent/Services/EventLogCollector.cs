using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;
using Microsoft.Extensions.Options;
using SignalScope.Agent.Models;
using AgentFileInfo = SignalScope.Agent.Models.FileInfo;

namespace SignalScope.Agent.Services;

public sealed class EventLogCollector : BackgroundService
{
    private readonly OfflineBuffer _buffer;
    private readonly ILogger<EventLogCollector> _logger;
    private readonly string _hostname = Environment.MachineName;
    private readonly List<EventLogWatcher> _watchers = [];

    public EventLogCollector(OfflineBuffer buffer, ILogger<EventLogCollector> logger, IOptions<AgentOptions> _)
    {
        _buffer = buffer;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        StartWatcher("Security", "*[System[(EventID=4624 or EventID=4625 or EventID=4769 or EventID=5140)]]", stoppingToken);
        StartWatcher("Microsoft-Windows-Sysmon/Operational", "*[System[(EventID=1 or EventID=3 or EventID=10 or EventID=11 or EventID=22)]]", stoppingToken);
        await Task.Delay(Timeout.Infinite, stoppingToken);
    }

    private void StartWatcher(string channel, string query, CancellationToken stoppingToken)
    {
        try
        {
            var watcher = new EventLogWatcher(new EventLogQuery(channel, PathType.LogName, query));
            watcher.EventRecordWritten += async (_, args) =>
            {
                if (args.EventException is not null)
                {
                    _logger.LogWarning(args.EventException, "Event log watcher error on {Channel}", channel);
                    return;
                }
                if (args.EventRecord is null) return;
                using (args.EventRecord)
                {
                    try
                    {
                        var securityEvent = MapEvent(args.EventRecord);
                        if (securityEvent is not null)
                        {
                            await _buffer.EnqueueAsync(securityEvent, stoppingToken);
                        }
                    }
                    catch (Exception exception) when (exception is not OperationCanceledException)
                    {
                        _logger.LogWarning(exception, "Could not map event from {Channel}", channel);
                    }
                }
            };
            watcher.Enabled = true;
            _watchers.Add(watcher);
            _logger.LogInformation("Watching Windows event channel {Channel}", channel);
        }
        catch (Exception exception)
        {
            _logger.LogError(exception, "Could not watch Windows event channel {Channel}", channel);
        }
    }

    private SecurityEvent? MapEvent(EventRecord record)
    {
        var document = XDocument.Parse(record.ToXml());
        var data = document.Descendants().Where(element => element.Name.LocalName == "Data")
            .ToDictionary(element => (string?)element.Attribute("Name") ?? "", element => element.Value, StringComparer.OrdinalIgnoreCase);
        string? Value(string key) => data.TryGetValue(key, out var value) ? value : null;
        var id = record.Id;
        var channel = record.ProviderName?.Contains("Sysmon", StringComparison.OrdinalIgnoreCase) == true
            ? "Microsoft-Windows-Sysmon/Operational" : "Security";
        var time = record.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow;

        var category = "authentication";
        var outcome = "unknown";
        string? action = null;
        string? user = null;
        string? sourceIp = null;
        string? destinationIp = null;
        int? destinationPort = null;
        string? processName = null;
        string? executable = null;
        string? commandLine = null;
        string? parentPid = null;
        string? parentName = null;
        string? targetName = null;
        string? targetImage = null;
        string? grantedAccess = null;
        string? filePath = null;
        string? queryName = null;
        string? dnsResponse = null;
        string? protocol = null;
        string? ticketEncryptionType = null;
        string? serviceName = null;
        string? shareName = null;

        if (channel == "Security")
        {
            switch (id)
            {
                case 4624:
                case 4625:
                    outcome = id == 4624 ? "success" : "failure";
                    action = "logon";
                    user = Value("TargetUserName") ?? Value("SubjectUserName");
                    sourceIp = Value("IpAddress");
                    break;
                case 4769:
                    category = "authentication";
                    outcome = "success";
                    action = "kerberos_service_ticket";
                    user = Value("TargetUserName");
                    serviceName = Value("ServiceName");
                    ticketEncryptionType = Value("TicketEncryptionType");
                    break;
                case 5140:
                    category = "network";
                    outcome = "success";
                    action = "share_access";
                    user = Value("SubjectUserName");
                    sourceIp = Value("IpAddress");
                    shareName = Value("ShareName");
                    break;
                default:
                    return null;
            }
        }
        else
        {
            switch (id)
            {
                case 1:
                    category = "process";
                    action = "process_start";
                    user = Value("User");
                    executable = Value("Image");
                    processName = executable is null ? null : Path.GetFileName(executable);
                    commandLine = Value("CommandLine");
                    parentPid = Value("ParentProcessId");
                    parentName = Value("ParentImage") is { } parentImage ? Path.GetFileName(parentImage) : null;
                    break;
                case 3:
                    category = "network";
                    action = "network_connection";
                    sourceIp = Value("SourceIp");
                    destinationIp = Value("DestinationIp");
                    destinationPort = int.TryParse(Value("DestinationPort"), out var port) ? port : null;
                    protocol = Value("Protocol")?.ToLowerInvariant() switch
                    {
                        "tcp" => "tcp",
                        "udp" => "udp",
                        "icmp" => "icmp",
                        _ => null
                    };
                    break;
                case 10:
                    category = "process";
                    action = "process_access";
                    executable = Value("SourceImage");
                    processName = executable is null ? null : Path.GetFileName(executable);
                    targetImage = Value("TargetImage");
                    targetName = targetImage is null ? null : Path.GetFileName(targetImage);
                    grantedAccess = Value("GrantedAccess");
                    parentPid = Value("SourceProcessId");
                    break;
                case 11:
                    category = "file";
                    action = "file_create";
                    filePath = Value("TargetFilename");
                    break;
                case 22:
                    category = "dns";
                    action = "dns_query";
                    queryName = Value("QueryName");
                    dnsResponse = Value("QueryStatus");
                    break;
                default:
                    return null;
            }
        }

        return new SecurityEvent
        {
            Timestamp = new DateTimeOffset(DateTime.SpecifyKind(time, DateTimeKind.Utc)),
            Host = new HostInfo { Name = _hostname, Os = "windows" },
            Source = new SourceInfo { Ip = sourceIp },
            Destination = new DestinationInfo { Ip = destinationIp, Port = destinationPort },
            Process = new ProcessInfo
            {
                Name = processName, Executable = executable, CommandLine = commandLine,
                ParentPid = parentPid, ParentName = parentName, TargetName = targetName,
                TargetImage = targetImage, GrantedAccess = grantedAccess
            },
            User = new UserInfo { Name = user },
            Winlog = new WinlogInfo
            {
                Channel = channel, TicketEncryptionType = ticketEncryptionType,
                ServiceName = serviceName, ShareName = shareName
            },
            File = new AgentFileInfo { Path = filePath, Name = filePath is null ? null : Path.GetFileName(filePath) },
            Dns = new DnsInfo { QueryName = queryName, ResponseCode = dnsResponse },
            Network = new NetworkInfo { Protocol = protocol },
            EventCategory = category,
            EventOutcome = outcome,
            EventAction = action,
            EventCode = id.ToString(),
            RawLog = record.ToXml()
        };
    }

    public override Task StopAsync(CancellationToken cancellationToken)
    {
        foreach (var watcher in _watchers)
        {
            watcher.Enabled = false;
            watcher.Dispose();
        }
        _watchers.Clear();
        return base.StopAsync(cancellationToken);
    }
}
