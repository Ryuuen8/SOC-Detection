using Microsoft.Extensions.Options;
using SignalScope.Agent;
using SignalScope.Agent.Services;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.Configure<AgentOptions>(builder.Configuration);
builder.Services.AddWindowsService(options => options.ServiceName = "SignalScope Agent");
builder.Services.AddSingleton<OfflineBuffer>();
builder.Services.AddSingleton(sp =>
{
    var options = sp.GetRequiredService<IOptions<AgentOptions>>().Value;
    var client = new HttpClient { BaseAddress = new Uri(options.ApiUrl.TrimEnd('/') + "/") };
    client.DefaultRequestHeaders.Add("X-API-Key", options.ApiKey);
    client.DefaultRequestHeaders.Add("Accept", "application/json");
    return client;
});
builder.Services.AddHostedService<EventLogCollector>();
builder.Services.AddHostedService<AgentLifecycleService>();
builder.Services.AddHostedService<ActiveResponseWorker>();

await builder.Build().RunAsync();
