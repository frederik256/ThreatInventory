using System.CommandLine;
using System.Globalization;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text.Json;
using Spectre.Console;
using ThreatInventory.Core.Control;
using ThreatInventory.Cli;

var json = new Option<bool>("--json") { Description = "Print a machine-readable JSON response.", Recursive = true };
var pipe = new Option<string?>("--pipe") { Description = "Override the Windows named pipe name.", Recursive = true };
var socket = new Option<string?>("--socket") { Description = "Override the Linux Unix socket path.", Recursive = true };
var root = new RootCommand("Manage the local ThreatInventory service.");
root.Options.Add(json);
root.Options.Add(pipe);
root.Options.Add(socket);

var watch = new Option<bool>("--watch") { Description = "Refresh service status until Ctrl+C." };
var noWait = new Option<bool>("--no-wait") { Description = "Return after queuing instead of waiting for completion." };
AddCommand("status", "Show service health and scan status.", _ => new("status"), [watch]);

var name = new Option<string?>("--name") { Description = "Match part of an application name." };
var vendor = new Option<string?>("--vendor") { Description = "Match part of a vendor name." };
var path = new Option<string?>("--path") { Description = "Match part of an install or evidence path." };
AddCommand("inventory", "List discovered applications.", result => new("inventory")
{
    Name = result.GetValue(name), Vendor = result.GetValue(vendor), Path = result.GetValue(path)
}, [name, vendor, path]);

var status = Choice("--status", "Finding state (default: active).", "active", "snoozed", "resolved", "all");
var severity = Choice("--severity", "Finding severity.", "low", "medium", "high", "critical");
var type = Choice("--type", "Finding type.", "cve", "eol", "outdated");
AddCommand("findings", "List update and vulnerability findings.", result => new("findings")
{
    Status = result.GetValue(status), Severity = result.GetValue(severity), Type = result.GetValue(type)
}, [status, severity, type]);

var target = Choice("--target", "Which scan to start (default: all).", "discovery", "intel", "all");
AddCommand("scan", "Request a scan and show progress until it finishes.",
    result => new("scan") { Target = result.GetValue(target) }, [target, noWait]);

var snoozeId = new Argument<string>("id") { Description = "Finding ID." };
var reason = new Option<string>("--reason") { Required = true, Description = "Why the finding is being snoozed." };
var until = new Option<string>("--until")
{
    Required = true,
    Description = "Expiry as an ISO 8601 timestamp with offset, or a duration such as 7d, 8h, or 30m."
};
AddCommand("snooze", "Temporarily suppress a finding.", result =>
{
    if (!TryExpiry(result.GetRequiredValue(until), out var expires))
        throw new CommandInputException("Use a future ISO 8601 timestamp with offset or a positive duration (e.g. 7d).");
    return new("snooze")
    {
        FindingId = result.GetRequiredValue(snoozeId), Reason = result.GetRequiredValue(reason), UntilUtc = expires
    };
}, [reason, until], snoozeId);

var unsnoozeId = new Argument<string>("id") { Description = "Finding ID." };
AddCommand("unsnooze", "Remove a finding's snooze.",
    result => new("unsnooze") { FindingId = result.GetRequiredValue(unsnoozeId) }, argument: unsnoozeId);

var secret = new Command("secret", "Manage stored credentials.");
var set = new Command("set", "Set or rotate credentials without putting values in command-line arguments.");
var smtp = new Option<bool>("--smtp-password") { Description = "Set the SMTP password." };
var mcp = new Option<bool>("--mcp-bearer-token") { Description = "Set the MCP bearer token." };
var nvd = new Option<bool>("--nvd-api-key") { Description = "Set the optional NVD API key." };
var clearNvd = new Option<bool>("--clear-nvd-api-key") { Description = "Remove the NVD API key and use public limits." };
var stdin = new Option<bool>("--from-stdin")
{
    Description = "Read one line per selected secret in this order: SMTP password, MCP bearer token, NVD API key."
};
set.Options.Add(smtp);
set.Options.Add(mcp);
set.Options.Add(nvd);
set.Options.Add(clearNvd);
set.Options.Add(stdin);
set.SetAction((result, token) => RunAsync(result, ct => ReadSecretsAsync(result, ct), token));
secret.Subcommands.Add(set);
root.Subcommands.Add(secret);
AddCommand("config", "Show and validate non-secret service configuration.", _ => new("config"));

var parsed = root.Parse(args);
if (parsed.Errors.Count > 0 && args.Contains("secret", StringComparer.Ordinal))
    return Fail("Invalid secret command. Use 'threatinv secret set --help'; never pass credentials as arguments.",
        args.Contains("--json", StringComparer.Ordinal));
if (parsed.Errors.Count > 0 && args.Contains("--json", StringComparer.Ordinal))
    return Fail(string.Join(" ", parsed.Errors.Select(error => error.Message)), true);
return await parsed.InvokeAsync();

void AddCommand(string commandName, string description, Func<ParseResult, ControlRequest> request,
    Option[]? options = null, Argument? argument = null)
{
    var command = new Command(commandName, description);
    foreach (var option in options ?? [])
        command.Options.Add(option);
    if (argument is not null)
        command.Arguments.Add(argument);
    command.SetAction((result, token) => RunAsync(result, _ => Task.FromResult(request(result)), token));
    root.Subcommands.Add(command);
}

async Task<int> RunAsync(ParseResult result, Func<CancellationToken, Task<ControlRequest>> request,
    CancellationToken token)
{
    var asJson = result.GetValue(json);
    var watching = false;
    var waiting = false;
    try
    {
        if (OperatingSystem.IsWindows() && result.GetValue(socket) is not null ||
            OperatingSystem.IsLinux() && result.GetValue(pipe) is not null)
            return Fail("Use --pipe on Windows or --socket on Linux.", asJson);
        var client = new ControlPipeClient(result.GetValue(pipe), result.GetValue(socket),
            Environment.GetEnvironmentVariable("ThreatInventory__ServiceAccount"));
        var command = await request(token);
        watching = command.Command == "status" && result.GetValue(watch);
        var response = await client.SendAsync(command, token);
        if (!response.Ok || response.Data is not { } data)
            return Fail(response.Error ?? "The service returned no data.", asJson);
        if (watching)
        {
            await LiveScanOutput.WatchAsync(AnsiConsole.Console, client, data, asJson, token);
            return 0;
        }
        if (command.Command == "scan" && !result.GetValue(noWait))
        {
            waiting = true;
            return await LiveScanOutput.WaitAsync(AnsiConsole.Console, client, data, asJson, token);
        }
        if (asJson)
            Console.WriteLine(data.GetRawText());
        else
            ControlOutput.Write(AnsiConsole.Console, command.Command, data);
        return 0;
    }
    catch (CommandInputException ex) { return Fail(ex.Message, asJson); }
    catch (ControlActivityException ex) { return Fail(ex.Message, asJson); }
    catch (OperationCanceledException) when (watching && token.IsCancellationRequested) { return 0; }
    catch (OperationCanceledException) when (waiting && token.IsCancellationRequested)
    {
        return Fail("Stopped waiting. Queued scans continue in the service.", asJson);
    }
    catch (OperationCanceledException) { return Fail("The control request timed out or was cancelled.", asJson); }
    catch (UnauthorizedAccessException)
    {
        return Fail("Access to the service was denied. Run as an administrator and verify the endpoint identity.", asJson);
    }
    catch (Exception ex) when (ex is IOException or SocketException or ArgumentException or
                               JsonException or PlatformNotSupportedException or IdentityNotMappedException)
    {
        return Fail("Could not communicate with the service. Check that it is running and verify the endpoint.", asJson);
    }
}

async Task<ControlRequest> ReadSecretsAsync(ParseResult result, CancellationToken token)
{
    var setSmtp = result.GetValue(smtp);
    var setMcp = result.GetValue(mcp);
    var setNvd = result.GetValue(nvd);
    var removeNvd = result.GetValue(clearNvd);
    var useStdin = result.GetValue(stdin);
    if (!setSmtp && !setMcp && !setNvd && !removeNvd)
        throw new CommandInputException("Select at least one secret to set or clear.");
    if (setNvd && removeNvd)
        throw new CommandInputException("Select either --nvd-api-key or --clear-nvd-api-key.");
    if (!useStdin && (setSmtp || setMcp || setNvd) && (Console.IsInputRedirected || Console.IsErrorRedirected))
        throw new CommandInputException("Use --from-stdin when a terminal is not available.");
    var prompt = useStdin ? null : AnsiConsole.Create(new AnsiConsoleSettings { Out = new AnsiConsoleOutput(Console.Error) });
    return new("secret.set")
    {
        SmtpPassword = setSmtp ? await ReadSecretAsync("SMTP password") : null,
        McpBearerToken = setMcp ? await ReadSecretAsync("MCP bearer token") : null,
        NvdApiKey = setNvd ? await ReadSecretAsync("NVD API key") : null,
        ClearNvdApiKey = removeNvd
    };

    async Task<string> ReadSecretAsync(string label)
    {
        var value = prompt is null
            ? await Console.In.ReadLineAsync(token)
            : prompt.Prompt(new TextPrompt<string>(label + ":").Secret());
        if (string.IsNullOrWhiteSpace(value))
            throw new CommandInputException($"Missing {label}. Supply one non-empty line per selected secret.");
        return value;
    }
}

static int Fail(string error, bool asJson)
{
    if (asJson)
        Console.WriteLine(JsonSerializer.Serialize(new { error }));
    else
        Console.Error.WriteLine("Error: " + ControlOutput.Safe(error));
    return 1;
}

static Option<string?> Choice(string name, string description, params string[] values)
{
    var option = new Option<string?>(name) { Description = description };
    option.AcceptOnlyFromAmong(values);
    return option;
}

static bool TryExpiry(string value, out DateTimeOffset expires)
{
    var now = DateTimeOffset.UtcNow;
    if (DateTimeOffset.TryParseExact(value,
        ["yyyy-MM-dd'T'HH:mmK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK"],
        CultureInfo.InvariantCulture, DateTimeStyles.None, out expires) &&
        (value.EndsWith('Z') || value.Length > 16 && value[^6] is '+' or '-'))
        return expires > now;

    var unit = value.Length > 1 ? value[^1] switch { 'd' => 1440, 'h' => 60, 'm' => 1, _ => 0 } : 0;
    if (unit == 0 || !int.TryParse(value.AsSpan(0, value.Length - 1), NumberStyles.None,
        CultureInfo.InvariantCulture, out var count) || count <= 0 ||
        count * (double)unit >= (DateTimeOffset.MaxValue - now).TotalMinutes)
        return false;
    expires = now.AddMinutes(count * (double)unit);
    return true;
}

sealed class CommandInputException(string message) : Exception(message);
