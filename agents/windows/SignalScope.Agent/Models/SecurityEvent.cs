using System.Text.Json.Serialization;

namespace SignalScope.Agent.Models;

public sealed class SecurityEvent
{
    [JsonPropertyName("event_id")]
    public string EventId { get; init; } = Guid.NewGuid().ToString();

    [JsonPropertyName("timestamp")]
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;

    [JsonPropertyName("host")]
    public HostInfo Host { get; init; } = new();

    [JsonPropertyName("source")]
    public SourceInfo Source { get; init; } = new();

    [JsonPropertyName("destination")]
    public DestinationInfo Destination { get; init; } = new();

    [JsonPropertyName("process")]
    public ProcessInfo Process { get; init; } = new();

    [JsonPropertyName("user")]
    public UserInfo User { get; init; } = new();

    [JsonPropertyName("winlog")]
    public WinlogInfo Winlog { get; init; } = new();

    [JsonPropertyName("file")]
    public FileInfo File { get; init; } = new();

    [JsonPropertyName("dns")]
    public DnsInfo Dns { get; init; } = new();

    [JsonPropertyName("network")]
    public NetworkInfo Network { get; init; } = new();

    [JsonPropertyName("event.category")]
    public string EventCategory { get; init; } = "authentication";

    [JsonPropertyName("event.outcome")]
    public string EventOutcome { get; init; } = "unknown";

    [JsonPropertyName("event.action")]
    public string? EventAction { get; init; }

    [JsonPropertyName("event.code")]
    public string? EventCode { get; init; }

    [JsonPropertyName("raw_log")]
    public string RawLog { get; init; } = "";
}

public sealed class HostInfo
{
    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("os")]
    public string? Os { get; init; }
}

public sealed class SourceInfo
{
    [JsonPropertyName("ip")]
    public string? Ip { get; init; }
}

public sealed class DestinationInfo
{
    [JsonPropertyName("ip")]
    public string? Ip { get; init; }

    [JsonPropertyName("port")]
    public int? Port { get; init; }
}

public sealed class ProcessInfo
{
    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("executable")]
    public string? Executable { get; init; }

    [JsonPropertyName("command_line")]
    public string? CommandLine { get; init; }

    [JsonPropertyName("parent_pid")]
    public string? ParentPid { get; init; }

    [JsonPropertyName("parent_name")]
    public string? ParentName { get; init; }

    [JsonPropertyName("target_name")]
    public string? TargetName { get; init; }

    [JsonPropertyName("target_image")]
    public string? TargetImage { get; init; }

    [JsonPropertyName("granted_access")]
    public string? GrantedAccess { get; init; }
}

public sealed class UserInfo
{
    [JsonPropertyName("name")]
    public string? Name { get; init; }
}

public sealed class WinlogInfo
{
    [JsonPropertyName("channel")]
    public string? Channel { get; init; }

    [JsonPropertyName("ticket_encryption_type")]
    public string? TicketEncryptionType { get; init; }

    [JsonPropertyName("service_name")]
    public string? ServiceName { get; init; }

    [JsonPropertyName("share_name")]
    public string? ShareName { get; init; }
}

public sealed class FileInfo
{
    [JsonPropertyName("path")]
    public string? Path { get; init; }

    [JsonPropertyName("name")]
    public string? Name { get; init; }
}

public sealed class DnsInfo
{
    [JsonPropertyName("query_name")]
    public string? QueryName { get; init; }

    [JsonPropertyName("response_code")]
    public string? ResponseCode { get; init; }
}

public sealed class NetworkInfo
{
    [JsonPropertyName("protocol")]
    public string? Protocol { get; init; }
}
