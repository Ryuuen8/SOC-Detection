using System.Net;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using SignalScope.Agent.Models;

namespace SignalScope.Agent.Services;

public sealed class AgentLifecycleService : BackgroundService
{
    private readonly HttpClient _http;
    private readonly OfflineBuffer _buffer;
    private readonly AgentOptions _options;
    private readonly ILogger<AgentLifecycleService> _logger;
    private string? _configEtag;
    private JsonElement _effectiveConfig;

    public AgentLifecycleService(
        HttpClient http,
        OfflineBuffer buffer,
        IOptions<AgentOptions> options,
        ILogger<AgentLifecycleService> logger)
    {
        _http = http;
        _buffer = buffer;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(_options.AgentId) || string.IsNullOrWhiteSpace(_options.ApiKey))
        {
            throw new InvalidOperationException("AgentId and ApiKey must be configured");
        }
        while (!stoppingToken.IsCancellationRequested)
        {
            await HeartbeatAsync(stoppingToken);
            await SyncConfigAsync(stoppingToken);
            await UploadBufferedEventsAsync(stoppingToken);
            var interval = ReadConfigInteger("heartbeat_interval_seconds", _options.HeartbeatIntervalSeconds, 5, 3600);
            await Task.Delay(TimeSpan.FromSeconds(interval), stoppingToken);
        }
    }

    private async Task HeartbeatAsync(CancellationToken cancellationToken)
    {
        var payload = new Dictionary<string, string>
        {
            ["hostname"] = Environment.MachineName,
            ["os"] = "windows",
            ["os_version"] = Environment.OSVersion.VersionString,
            ["agent_version"] = typeof(AgentLifecycleService).Assembly.GetName().Version?.ToString() ?? "1.0.0",
            ["architecture"] = RuntimeInformation.OSArchitecture.ToString()
        };
        try
        {
            using var response = await _http.PostAsync(
                $"api/v1/agents/{Uri.EscapeDataString(_options.AgentId)}/heartbeat",
                JsonContent(payload), cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("Heartbeat returned HTTP {StatusCode}", (int)response.StatusCode);
            }
        }
        catch (HttpRequestException exception)
        {
            _logger.LogWarning(exception, "SignalScope heartbeat failed");
        }
    }

    private async Task SyncConfigAsync(CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get, $"api/v1/agents/{Uri.EscapeDataString(_options.AgentId)}/config");
        if (!string.IsNullOrEmpty(_configEtag))
        {
            request.Headers.IfNoneMatch.Add(new EntityTagHeaderValue($"\"{_configEtag}\""));
        }
        try
        {
            using var response = await _http.SendAsync(request, cancellationToken);
            if (response.StatusCode == HttpStatusCode.NotModified) return;
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("Configuration poll returned HTTP {StatusCode}", (int)response.StatusCode);
                return;
            }
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            var root = document.RootElement;
            var etag = root.TryGetProperty("etag", out var etagElement) ? etagElement.GetString() : null;
            if (etag is not null && etag == _configEtag) return;
            _configEtag = etag;
            _effectiveConfig = root.TryGetProperty("config", out var config) ? config.Clone() : default;
            _logger.LogInformation("Agent configuration synchronized (version {Version})",
                root.TryGetProperty("version", out var version) ? version.GetString() : "unknown");
        }
        catch (HttpRequestException exception)
        {
            _logger.LogWarning(exception, "SignalScope configuration sync failed");
        }
        catch (JsonException exception)
        {
            _logger.LogError(exception, "SignalScope returned invalid configuration JSON");
        }
    }

    private async Task UploadBufferedEventsAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            var batchSize = ReadConfigInteger("batch_size", 100, 1, 1000);
            var rows = await _buffer.ReadBatchAsync(batchSize, cancellationToken);
            if (rows.Count == 0) return;
            var ids = rows.Select(row => row.Id).ToArray();
            var payload = "[" + string.Join(",", rows.Select(row => row.Payload)) + "]";
            try
            {
                using var content = new StringContent(payload, Encoding.UTF8, "application/json");
                using var response = await _http.PostAsync("api/v1/ingest", content, cancellationToken);
                if (!response.IsSuccessStatusCode)
                {
                    _logger.LogWarning("Ingest returned HTTP {StatusCode}; retaining {Count} buffered events",
                        (int)response.StatusCode, rows.Count);
                    return;
                }
                await _buffer.DeleteBatchAsync(ids, cancellationToken);
            }
            catch (HttpRequestException exception)
            {
                _logger.LogWarning(exception, "SignalScope ingest unavailable; retaining {Count} buffered events", rows.Count);
                return;
            }
        }
    }

    private static StringContent JsonContent(object value)
    {
        return new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json");
    }

    private int ReadConfigInteger(string key, int fallback, int minimum, int maximum)
    {
        if (_effectiveConfig.ValueKind != JsonValueKind.Object ||
            !_effectiveConfig.TryGetProperty(key, out var value) ||
            value.ValueKind != JsonValueKind.Number ||
            !value.TryGetInt32(out var configured))
            return fallback;
        return Math.Clamp(configured, minimum, maximum);
    }
}
