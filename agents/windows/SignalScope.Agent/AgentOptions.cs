namespace SignalScope.Agent;

public sealed class AgentOptions
{
    public string ApiUrl { get; set; } = "";
    public string AgentId { get; set; } = "";
    public string ApiKey { get; set; } = "";
    public int HeartbeatIntervalSeconds { get; set; } = 60;
    public bool AllowActiveResponse { get; set; }
    public string BufferDbPath { get; set; } = @"C:\ProgramData\SignalScope\buffer.sqlite3";
}
