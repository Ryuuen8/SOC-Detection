using System.Diagnostics;
using System.ComponentModel;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace SignalScope.Agent.Services;

public sealed class ActiveResponseWorker : BackgroundService
{
    private readonly HttpClient _http;
    private readonly OfflineBuffer _buffer;
    private readonly AgentOptions _options;
    private readonly ILogger<ActiveResponseWorker> _logger;
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _expiryTasks = new(StringComparer.OrdinalIgnoreCase);

    public ActiveResponseWorker(HttpClient http, OfflineBuffer buffer, IOptions<AgentOptions> options, ILogger<ActiveResponseWorker> logger)
    {
        _http = http;
        _buffer = buffer;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await RestoreFirewallLeasesAsync(stoppingToken);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await PollAsync(stoppingToken);
            }
            catch (HttpRequestException exception)
            {
                _logger.LogWarning(exception, "Could not poll agent response actions");
            }
            await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
        }
    }

    private async Task PollAsync(CancellationToken cancellationToken)
    {
        using var response = await _http.GetAsync(
            $"api/v1/agents/{Uri.EscapeDataString(_options.AgentId)}/actions/pending", cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning("Pending action poll returned HTTP {StatusCode}", (int)response.StatusCode);
            return;
        }
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        if (document.RootElement.ValueKind != JsonValueKind.Array) return;
        foreach (var task in document.RootElement.EnumerateArray())
        {
            var taskId = GetString(task, "task_id");
            var agentId = GetString(task, "agent_id");
            if (string.IsNullOrWhiteSpace(taskId) || agentId != _options.AgentId)
            {
                _logger.LogError("Ignoring malformed or incorrectly scoped response task");
                continue;
            }

            var status = "completed";
            string message;
            try
            {
                var action = GetString(task, "action") ?? "";
                var parameters = task.TryGetProperty("parameters", out var value) ? value : default;
                message = await ExecuteAsync(action, parameters, taskId, cancellationToken);
            }
            catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or IOException or Win32Exception)
            {
                status = "failed";
                message = exception.Message;
            }
            await AcknowledgeAsync(taskId, status, message, cancellationToken);
        }
    }

    private async Task<string> ExecuteAsync(string action, JsonElement parameters, string taskId, CancellationToken cancellationToken)
    {
        var allowlisted = action is "block_ip" or "unblock_ip" or "kill_process" or "collect_diagnostics";
        if (!allowlisted) throw new ArgumentException("Action is not supported by the Windows agent");
        ValidateParameters(action, parameters);
        if (!_options.AllowActiveResponse) return $"Would execute {action}";
        return action switch
        {
            "block_ip" or "unblock_ip" => await UpdateFirewallAsync(action, parameters, cancellationToken),
            "kill_process" => KillProcess(parameters),
            "collect_diagnostics" => CollectDiagnostics(),
            _ => throw new ArgumentException("Action is not supported by the Windows agent")
        };
    }

    private static void ValidateParameters(string action, JsonElement parameters)
    {
        var names = parameters.ValueKind == JsonValueKind.Object
            ? parameters.EnumerateObject().Select(property => property.Name).ToHashSet(StringComparer.Ordinal)
            : throw new ArgumentException("Action parameters must be an object");
        if (action is "block_ip" or "unblock_ip")
        {
            if (names.Except(["ip", "target", "ttl_seconds", "allow_self_lockout"]).Any())
                throw new ArgumentException("Unsupported IP action parameters");
            var ip = GetString(parameters, "ip") ?? GetString(parameters, "target");
            if (ip is null || !IPAddress.TryParse(ip, out var address))
                throw new ArgumentException("A valid IP address is required");
            if (parameters.TryGetProperty("allow_self_lockout", out var lockout) &&
                lockout.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                throw new ArgumentException("allow_self_lockout must be a boolean");
            if (action == "block_ip")
            {
                var allowPrivate = parameters.TryGetProperty("allow_self_lockout", out var allow) &&
                    allow.ValueKind == JsonValueKind.True;
                if (!allowPrivate && IsRestrictedAddress(address))
                    throw new ArgumentException("Blocking a private, loopback, link-local, or unspecified address requires allow_self_lockout=true");
                if (parameters.TryGetProperty("ttl_seconds", out var ttl) &&
                    (ttl.ValueKind != JsonValueKind.Number || !ttl.TryGetInt32(out var seconds) || seconds is < 1 or > 86400))
                    throw new ArgumentException("ttl_seconds must be an integer between 1 and 86400");
            }
            return;
        }
        if (action == "kill_process")
        {
            if (!(names.SetEquals(["pid"]) || names.SetEquals(["target"])))
                throw new ArgumentException("kill_process requires either pid or target");
            if (names.Contains("pid") && (!parameters.GetProperty("pid").TryGetInt32(out var pid) || pid <= 0))
                throw new ArgumentException("pid must be a positive 32-bit integer");
            if (names.Contains("target") && !System.Text.RegularExpressions.Regex.IsMatch(
                GetString(parameters, "target") ?? "", @"\A[A-Za-z0-9_.:-]{1,128}\z"))
                throw new ArgumentException("target must be a valid process name");
            return;
        }
        if (names.Count != 0) throw new ArgumentException($"{action} does not accept parameters");
    }

    private async Task<string> UpdateFirewallAsync(string action, JsonElement parameters, CancellationToken cancellationToken)
    {
        var address = IPAddress.Parse(GetString(parameters, "ip") ?? GetString(parameters, "target")!).ToString();
        var ruleName = "SignalScope-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(address)))[..16];
        if (action == "block_ip")
        {
            var ttl = parameters.TryGetProperty("ttl_seconds", out var ttlValue) ? ttlValue.GetInt32() : 3600;
            var expiresAt = DateTimeOffset.UtcNow.AddSeconds(ttl);
            await _buffer.SaveFirewallLeaseAsync(address, expiresAt, cancellationToken);
            try
            {
                await SetFirewallRuleAsync(action, address, ruleName, cancellationToken);
            }
            catch
            {
                await _buffer.DeleteFirewallLeaseAsync(address, cancellationToken);
                throw;
            }
            ScheduleExpiration(address, ruleName, expiresAt, cancellationToken);
        }
        else
        {
            await SetFirewallRuleAsync(action, address, ruleName, cancellationToken);
            await _buffer.DeleteFirewallLeaseAsync(address, cancellationToken);
            if (_expiryTasks.TryRemove(address, out var expiry))
            {
                expiry.Cancel();
                expiry.Dispose();
            }
        }
        return $"{action} applied for {address}";
    }

    private async Task SetFirewallRuleAsync(string action, string address, string ruleName, CancellationToken cancellationToken)
    {
        var arguments = action == "block_ip"
            ? new[] { "advfirewall", "firewall", "add", "rule", $"name={ruleName}", "dir=in", "action=block", $"remoteip={address}", "enable=yes" }
            : new[] { "advfirewall", "firewall", "delete", "rule", $"name={ruleName}" };
        await RunNetshAsync(arguments, cancellationToken);
    }

    private async Task RestoreFirewallLeasesAsync(CancellationToken stoppingToken)
    {
        foreach (var lease in await _buffer.ReadFirewallLeasesAsync(stoppingToken))
        {
            var ruleName = "SignalScope-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(lease.Ip)))[..16];
            ScheduleExpiration(lease.Ip, ruleName, lease.ExpiresAt, stoppingToken);
        }
    }

    private void ScheduleExpiration(string address, string ruleName, DateTimeOffset expiresAt, CancellationToken stoppingToken)
    {
        if (_expiryTasks.TryRemove(address, out var previous))
        {
            previous.Cancel();
        }
        var source = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        _expiryTasks[address] = source;
        _ = ExpireFirewallLeaseAsync(address, ruleName, expiresAt, source);
    }

    private async Task ExpireFirewallLeaseAsync(string address, string ruleName, DateTimeOffset expiresAt, CancellationTokenSource source)
    {
        try
        {
            while (!source.IsCancellationRequested)
            {
                var remaining = expiresAt - DateTimeOffset.UtcNow;
                if (remaining > TimeSpan.Zero)
                    await Task.Delay(remaining, source.Token);
                try
                {
                    await SetFirewallRuleAsync("unblock_ip", address, ruleName, source.Token);
                    await _buffer.DeleteFirewallLeaseAsync(address, source.Token);
                    return;
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    _logger.LogError(exception, "Could not expire firewall block for {Address}; retrying", address);
                    await Task.Delay(TimeSpan.FromSeconds(60), source.Token);
                }
            }
        }
        catch (OperationCanceledException) when (source.IsCancellationRequested)
        {
        }
        finally
        {
            if (_expiryTasks.TryGetValue(address, out var current) && ReferenceEquals(current, source))
                _expiryTasks.TryRemove(address, out _);
            source.Dispose();
        }
    }

    private static async Task RunNetshAsync(IEnumerable<string> arguments, CancellationToken cancellationToken)
    {
        var executable = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new IOException("Could not start netsh.exe");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(true);
            throw new IOException("netsh.exe timed out");
        }
        if (process.ExitCode != 0) throw new IOException($"netsh.exe exited with code {process.ExitCode}");
    }

    private static string KillProcess(JsonElement parameters)
    {
        Process target;
        if (parameters.TryGetProperty("pid", out var pidValue))
        {
            var pid = pidValue.GetInt32();
            if (pid <= 4 || pid == Environment.ProcessId)
                throw new ArgumentException("Refusing to terminate a protected system or agent process");
            target = Process.GetProcessById(pid);
        }
        else
        {
            var name = Path.GetFileNameWithoutExtension(GetString(parameters, "target"));
            var matches = Process.GetProcessesByName(name);
            if (matches.Length != 1)
            {
                foreach (var process in matches) process.Dispose();
                throw new ArgumentException("Process target must match exactly one process");
            }
            target = matches[0];
            if (target.Id <= 4 || target.Id == Environment.ProcessId)
            {
                target.Dispose();
                throw new ArgumentException("Refusing to terminate a protected system or agent process");
            }
        }
        using (target)
        {
            target.Kill(entireProcessTree: false);
        }
        return "Termination signal sent to the requested process";
    }

    private static string CollectDiagnostics()
    {
        var drives = DriveInfo.GetDrives().Where(drive => drive.IsReady).Select(drive => new
        {
            drive.Name,
            drive.TotalSize,
            drive.AvailableFreeSpace
        });
        return JsonSerializer.Serialize(new
        {
            hostname = Environment.MachineName,
            os_version = Environment.OSVersion.VersionString,
            architecture = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString(),
            disks = drives
        });
    }

    private async Task AcknowledgeAsync(string taskId, string status, string message, CancellationToken cancellationToken)
    {
        var payload = new Dictionary<string, string>
        {
            ["status"] = status,
            ["result_message"] = message.Length > 4000 ? message[..4000] : message
        };
        using var response = await _http.PostAsJsonAsync(
            $"api/v1/agents/{Uri.EscapeDataString(_options.AgentId)}/actions/{Uri.EscapeDataString(taskId)}/ack",
            payload, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            _logger.LogError("Acknowledging task {TaskId} returned HTTP {StatusCode}", taskId, (int)response.StatusCode);
        }
    }

    private static string? GetString(JsonElement element, string property)
    {
        return element.ValueKind == JsonValueKind.Object &&
            element.TryGetProperty(property, out var value) &&
            value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private static bool IsRestrictedAddress(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal ||
            address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast))
            return true;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var ipv6Bytes = address.GetAddressBytes();
            return (ipv6Bytes[0] & 0xfe) == 0xfc ||
                (ipv6Bytes[0] == 0x20 && ipv6Bytes[1] == 0x01 && ipv6Bytes[2] == 0x0d && ipv6Bytes[3] == 0xb8);
        }
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        var ipv4Bytes = address.GetAddressBytes();
        return ipv4Bytes[0] == 10 ||
            (ipv4Bytes[0] == 172 && ipv4Bytes[1] is >= 16 and <= 31) ||
            (ipv4Bytes[0] == 192 && ipv4Bytes[1] == 168) ||
            (ipv4Bytes[0] == 169 && ipv4Bytes[1] == 254) ||
            ipv4Bytes[0] == 0 ||
            (ipv4Bytes[0] == 100 && ipv4Bytes[1] is >= 64 and <= 127) ||
            (ipv4Bytes[0] == 192 && ipv4Bytes[1] == 0 && ipv4Bytes[2] == 0) ||
            (ipv4Bytes[0] == 192 && ipv4Bytes[1] == 0 && ipv4Bytes[2] == 2) ||
            (ipv4Bytes[0] == 198 && ipv4Bytes[1] is 18 or 19) ||
            (ipv4Bytes[0] == 198 && ipv4Bytes[1] == 51 && ipv4Bytes[2] == 100) ||
            (ipv4Bytes[0] == 203 && ipv4Bytes[1] == 0 && ipv4Bytes[2] == 113) ||
            ipv4Bytes[0] >= 240;
    }
}
