using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;
using Spectre.Console;
using Spectre.Console.Rendering;
using ThreatInventory.Core.Control;

namespace ThreatInventory.Cli;

internal static class LiveScanOutput
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(1);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };

    internal static ScanProgressSnapshot[] ReadRuns(JsonElement data) =>
        data.Deserialize<ScanProgressSnapshot[]>(Json) ?? throw new JsonException("Missing scan progress.");

    internal static async Task WatchAsync(IAnsiConsole console, ControlPipeClient client, JsonElement data, bool asJson,
        CancellationToken token)
    {
        if (asJson || !IsInteractive(console))
        {
            using var redirected = OperatingSystem.IsLinux() && Console.IsOutputRedirected ? OpenRedirectedOutput() : null;
            var writer = redirected ?? Console.Out;
            var plainConsole = redirected is null || asJson ? console : AnsiConsole.Create(new AnsiConsoleSettings
            {
                Ansi = AnsiSupport.No,
                Interactive = InteractionSupport.No,
                Out = new AnsiConsoleOutput(redirected)
            });
            while (true)
            {
                try
                {
                    if (asJson)
                        writer.WriteLine(data.GetRawText());
                    else
                        ControlOutput.Write(plainConsole, "status", data);
                    redirected?.Flush();
                }
                catch (IOException) when (redirected is not null)
                {
                    return;
                }
                await Task.Delay(PollInterval, token);
                data = await DataAsync(client, new("status"), token);
            }
        }

        var frames = console.Profile.Capabilities.Unicode ? Spinner.Known.Dots.Frames : Spinner.Known.Line.Frames;
        var frame = 0;
        await console.Live(WatchPanel()).StartAsync(async context =>
        {
            context.Refresh();
            using var timer = new PeriodicTimer(PollInterval / 8);
            while (await timer.WaitForNextTickAsync(token))
            {
                frame++;
                if (frame % 8 == 0)
                    data = await DataAsync(client, new("status"), token);
                context.UpdateTarget(WatchPanel());
                context.Refresh();
            }
        });

        Panel WatchPanel() => new Panel(new Rows(new Text($"{frames[frame % frames.Count]} Refreshing · Ctrl+C to stop"),
            ControlOutput.Status(data))).Header("ThreatInventory status");
    }

    private static StreamWriter OpenRedirectedOutput()
    {
        // The Unix console stream suppresses EPIPE; write directly to stdout so a closed reader stops the watch.
        var stdout = new SafeFileHandle(new IntPtr(1), ownsHandle: false);
        return new StreamWriter(new FileStream(stdout, FileAccess.Write, bufferSize: 1), Console.OutputEncoding);
    }

    internal static async Task<int> WaitAsync(IAnsiConsole console, ControlPipeClient client, JsonElement acceptance,
        bool asJson, CancellationToken token)
    {
        var ids = new[] { "discoveryScanId", "intelScanId" }.Where(name =>
            acceptance.TryGetProperty(name, out var id) && id.ValueKind != JsonValueKind.Null)
            .Select(name => acceptance.GetProperty(name).GetGuid()).ToArray();
        if (ids.Length == 0)
            throw new ControlActivityException("The scan was queued, but this service does not report progress. Use --no-wait to queue without tracking.");

        var finished = new Dictionary<Guid, ScanProgressSnapshot>();
        var animate = !asJson && IsInteractive(console);
        var rejections = new[] { (Target: "discovery", Property: "discoveryRejectionReason"),
            (Target: "intel", Property: "intelRejectionReason") }
            .Where(item => acceptance.TryGetProperty(item.Property, out var reason) && reason.ValueKind == JsonValueKind.String)
            .Select(item => new Text($"{ControlOutput.Target(item.Target)}: not queued — " +
                ControlOutput.Safe(acceptance.GetProperty(item.Property).GetString()!))).ToArray();
        var runs = await PollAsync();
        if (animate)
        {
            var frame = 0;
            var unicode = console.Profile.Capabilities.Unicode;
            await console.Live(ScanPanel(runs, rejections, frame, unicode)).StartAsync(async context =>
            {
                context.Refresh();
                await UntilDoneAsync(() =>
                {
                    context.UpdateTarget(ScanPanel(runs, rejections, ++frame, unicode));
                    context.Refresh();
                });
            });
        }
        else
        {
            await UntilDoneAsync();
            if (!asJson)
                console.Write(ScanPanel(runs, rejections));
        }

        var failed = runs.Any(run => run.State != "completed");
        if (asJson)
        {
            var output = JsonNode.Parse(acceptance.GetRawText())!.AsObject();
            output["scans"] = JsonSerializer.SerializeToNode(runs, Json);
            if (failed)
                output["error"] = "One or more scans did not complete.";
            Console.WriteLine(output.ToJsonString());
        }

        return failed ? 1 : 0;

        async Task UntilDoneAsync(Action? refresh = null)
        {
            while (runs.Any(IsPending))
            {
                await Task.Delay(PollInterval, token);
                runs = await PollAsync();
                refresh?.Invoke();
            }
        }

        async Task<ScanProgressSnapshot[]> PollAsync()
        {
            var request = new ControlRequest("scan.progress") { ScanIds = ids.Where(id => !finished.ContainsKey(id)).ToArray() };
            var snapshots = ReadRuns(await DataAsync(client, request, token)).ToDictionary(snapshot => snapshot.Id);
            foreach (var id in request.ScanIds)
            {
                if (!snapshots.TryGetValue(id, out var snapshot))
                    throw new ControlActivityException("A scan is no longer tracked. Check the service status.");
                if (!IsPending(snapshot))
                    finished.Add(id, snapshot);
            }
            return ids.Select(id => finished.TryGetValue(id, out var snapshot) ? snapshot : snapshots[id]).ToArray();
        }
    }

    private static bool IsPending(ScanProgressSnapshot run) => run.State is "queued" or "running";

    internal static Panel ScanPanel(ScanProgressSnapshot[] runs, Text[] rejections, int? frame = null,
        bool unicode = false)
    {
        var full = unicode ? '━' : '=';
        var empty = unicode ? '─' : '-';
        var sections = new List<IRenderable>(rejections);
        foreach (var run in runs)
        {
            sections.Add(new Text($"{ControlOutput.Target(run.Target)}: {ControlOutput.Safe(run.State)} · {ControlOutput.Elapsed(run)}"));
            var table = new Table().AddColumns("Phase", "Items processed", "Progress", "State");
            foreach (var phase in run.Phases)
            {
                var percent = ControlOutput.Percent(phase);
                var filled = percent / 5;
                var unknown = phase.Total is null && phase.State != "completed";
                var progress = phase.State is "pending" or "skipped" ? "—" : unknown ? "Unknown total" : $"{percent}%";
                if (frame is { } tick && phase.State != "skipped")
                {
                    var offset = tick % 18;
                    var bar = unknown && phase.State == "running"
                        ? new string(empty, offset) + new string(full, 3) + new string(empty, 17 - offset)
                        : new string(full, filled) + new string(empty, 20 - filled);
                    progress = bar + " " + progress;
                }
                table.AddRow(new Text(ControlOutput.Safe(phase.Name)), new Text(ControlOutput.Units(phase)),
                    new Text(progress), new Text(ControlOutput.Safe(phase.State)));
            }
            sections.Add(table);
        }
        return new Panel(new Rows(sections)).Header("Scan progress");
    }

    private static bool IsInteractive(IAnsiConsole console) =>
        !Console.IsOutputRedirected && console.Profile.Capabilities is { Interactive: true, Ansi: true };

    private static async Task<JsonElement> DataAsync(ControlPipeClient client, ControlRequest request, CancellationToken token)
    {
        var response = await client.SendAsync(request, token);
        return response.Ok && response.Data is { } data ? data :
            throw new ControlActivityException(response.Error ?? "The service returned no data.");
    }
}

internal sealed class ControlActivityException(string message) : Exception(message);
