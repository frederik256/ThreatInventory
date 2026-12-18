using System.Globalization;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;
using MimeKit.Utils;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Alerts;

internal sealed class MailKitEmailNotifier(
    IOptions<ThreatInventoryOptions> options, ISecretsStore secretsStore) : IEmailNotifier
{
    public async Task NotifyAsync(IReadOnlyList<EmailAlert> updates,
        CancellationToken cancellationToken = default)
    {
        if (updates.Count == 0)
            return;

        var smtp = options.Value.Smtp;
        if (string.IsNullOrWhiteSpace(smtp.Host) || !smtp.UseTls)
            throw new InvalidOperationException("SMTP delivery is not configured with required TLS.");
        if (updates.Count > ActionEmailAlerts.MaxUpdatesPerEmail)
            throw new ArgumentOutOfRangeException(nameof(updates));

        using var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(smtp.From!));
        message.To.AddRange(smtp.To.Select(address => MailboxAddress.Parse(address)));
        message.Subject = "ThreatInventory: Action required";
        message.MessageId = MimeUtils.GenerateMessageId("threatinventory.invalid");
        message.Body = new TextPart("plain")
        {
            Text = "Review and remediate these software findings:\n\n" + string.Join("\n", updates.Select(FormatUpdate))
        };

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        using var client = new SmtpClient { LocalDomain = "[127.0.0.1]" };

        try
        {
            var password = !string.IsNullOrWhiteSpace(smtp.Username)
                ? (await secretsStore.LoadAsync(timeout.Token).ConfigureAwait(false)).SmtpPassword
                : null;
            if (!string.IsNullOrWhiteSpace(smtp.Username) && string.IsNullOrEmpty(password))
                throw new InvalidOperationException("SMTP password has not been provisioned in the secrets store.");

            await client.ConnectAsync(smtp.Host, smtp.Port,
                smtp.Port == 465 ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls,
                timeout.Token).ConfigureAwait(false);
            if (password is not null)
                await client.AuthenticateAsync(smtp.Username!, password, timeout.Token).ConfigureAwait(false);

            await client.SendAsync(new SmtpSendRequest(message), timeout.Token).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or SmtpCommandException or
                                            System.Security.Authentication.AuthenticationException or
                                            MailKit.Security.AuthenticationException or
                                            SslHandshakeException or System.Net.Sockets.SocketException ||
                                            exception is OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            throw new IOException("SMTP delivery did not complete.");
        }
    }

    private static string FormatUpdate(EmailAlert update) =>
        $"- {SafeField(update.ProductName)} (installed: {SafeField(update.InstalledVersion)}; " +
        $"recommended: {SafeField(update.RecommendedVersion)}) — " +
        (update.IsKnownExploited ? "Known exploited vulnerability" : update.Type switch
        {
            FindingType.Vulnerability => "Vulnerability",
            FindingType.EndOfLife => "End of life",
            FindingType.Outdated => "Manual update overdue",
            _ => "Update required"
        }) + $" ({update.Severity})";

    private static string SafeField(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "unknown";
        if (value.Length > 160 || value.Any(character => char.IsControl(character) ||
                char.GetUnicodeCategory(character) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or
                    UnicodeCategory.ParagraphSeparator || character is '/' or '\\' or '@' or ':'))
            return "[redacted]";

        return value.Trim();
    }
}
