using System.Text.Json;
using Spectre.Console;
using ThreatInventory.Core.Control;

namespace ThreatInventory.Cli;

public static class ControlOutput
{
    public static void Write(IAnsiConsole console, string command, JsonElement data)
    {
        switch (command)
        {
            case "status":
                console.Write(Status(data));
                break;
            case "inventory":
                WriteRows(console, data, "No matching applications.",
                    ("Application", "productName"), ("Version", "installedVersion"),
                    ("Vendor", "vendor"), ("Install path", "installDirectory"));
                break;
            case "findings":
                WriteFindings(console, data);
                break;
            default:
                var table = new Table().AddColumns("Setting", "Value");
                AddProperties(table, data, "");
                console.Write(table);
                break;
        }
    }

    internal static Rows Status(JsonElement data)
    {
        var table = new Table().AddColumns("Setting", "Value");
        AddProperties(table, data, "", "activity");
        if (!data.TryGetProperty("activity", out var activity))
            return new Rows(table, new Text("Scan activity is not available from this service."));

        var runs = LiveScanOutput.ReadRuns(activity);
        var scans = new Table().AddColumns("Scan", "Current phase", "Elapsed", "Items processed", "Phase progress");
        if (runs.Length == 0)
        {
            scans.AddRow("Idle", "—", "—", "—", "—");
            return new Rows(table, scans, new Text("No scans running."));
        }

        foreach (var run in runs)
        {
            var phase = run.Phases.FirstOrDefault(p => p.State == "running");
            var phaseName = phase?.Name ?? (run.State == "queued" ? "Queued" : "Between phases");
            var completed = run.Phases.Count(p => p.State is "completed" or "skipped");
            scans.AddRow(new Text(Target(run.Target)), new Text(Safe(phaseName)), new Text(Elapsed(run)),
                new Text(phase is null ? "—" : Units(phase)), new Text(phase?.Total is null
                    ? $"{completed}/{run.Phases.Length} phases completed"
                    : $"{Percent(phase)}% · {completed}/{run.Phases.Length} phases completed"));
        }
        return new Rows(table, scans);
    }

    internal static string Target(string target) => target switch
    {
        "discovery" => "Discovery",
        "intel" => "Intelligence",
        _ => Safe(target)
    };

    internal static string Elapsed(ScanProgressSnapshot run) =>
        TimeSpan.FromSeconds(Math.Floor(run.ElapsedSeconds)).ToString("c");

    internal static int Percent(ScanPhaseProgress phase) => phase.State == "completed" ? 100 :
        phase.Total is > 0 ? (int)Math.Clamp(100L * phase.Processed / phase.Total.Value, 0, 100) : 0;

    internal static string Units(ScanPhaseProgress phase) =>
        phase.Total is { } total ? $"{phase.Processed}/{total} {Safe(phase.Unit)}" :
        phase.State is "pending" or "skipped" ? "—" : $"{phase.Processed} {Safe(phase.Unit)}";

    private static void WriteFindings(IAnsiConsole console, JsonElement data)
    {
        if (data.GetArrayLength() == 0)
        {
            console.WriteLine("No matching findings.");
            return;
        }

        var table = new Table().AddColumns("#", "Type", "Severity", "Status", "Advisory", "Update to");
        var ids = new List<string>();
        foreach (var finding in data.EnumerateArray())
        {
            ids.Add(Cell(finding, "id"));
            table.AddRow(new Text(ids.Count.ToString()), new Text(Cell(finding, "type")),
                new Text(Cell(finding, "severity")), new Text(Cell(finding, "status")),
                new Text(Cell(finding, "vulnerabilityId")), new Text(Cell(finding, "recommendedVersion")));
        }
        console.Write(table);
        console.WriteLine("Finding IDs:");
        for (var i = 0; i < ids.Count; i++)
            console.Profile.Out.Writer.WriteLine($"{i + 1}: {ids[i]}");
    }

    private static void WriteRows(IAnsiConsole console, JsonElement data, string empty,
        params (string Title, string Property)[] columns)
    {
        if (data.GetArrayLength() == 0)
        {
            console.WriteLine(empty);
            return;
        }
        var table = new Table().AddColumns(columns.Select(c => c.Title).ToArray());
        foreach (var item in data.EnumerateArray())
            table.AddRow(columns.Select(c => new Text(Cell(item, c.Property))));
        console.Write(table);
    }

    private static string Cell(JsonElement row, string property) =>
        row.TryGetProperty(property, out var value) ? Format(value) : "—";

    private static void AddProperties(Table table, JsonElement data, string prefix, string? skip = null)
    {
        foreach (var property in data.EnumerateObject())
        {
            if (skip is not null && property.NameEquals(skip))
                continue;
            var name = prefix + property.Name;
            if (property.Value.ValueKind == JsonValueKind.Object && property.Value.EnumerateObject().Any())
                AddProperties(table, property.Value, name + ".");
            else
                table.AddRow(new Text(Safe(name)), new Text(Format(property.Value)));
        }
    }

    private static string Format(JsonElement value) => Safe(value.ValueKind switch
    {
        JsonValueKind.String => value.GetString()!,
        JsonValueKind.Array => value.GetArrayLength() == 0 ? "—" : string.Join(", ", value.EnumerateArray().Select(Format)),
        JsonValueKind.Null => "—",
        _ => value.GetRawText()
    });

    internal static string Safe(string value) => string.Concat(value.Select(c => char.IsControl(c) ? ' ' : c));
}
