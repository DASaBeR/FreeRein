using System.Diagnostics;
using System.Security;
using System.Text;

namespace FreeRein.Companion.Hooks;

/// <summary>Tells the user at the PC that Claude Code is waiting for an answer (Phase 11C-3, decision D11C-4).</summary>
public interface IClaudeDesktopAlert
{
    /// <summary>Shows that a question set is waiting.</summary>
    /// <param name="title">Short title, such as the first question's tab label.</param>
    /// <param name="text">The first question's text.</param>
    void ShowQuestion(string title, string text);
}

/// <summary>Does nothing (other platforms, tests).</summary>
public sealed class NoDesktopAlert : IClaudeDesktopAlert
{
    /// <inheritdoc />
    public void ShowQuestion(string title, string text)
    {
    }
}

/// <summary>
/// A Windows toast through Windows PowerShell. Clicking it opens the Companion dashboard, where the question can be answered.
/// The text is XML-escaped and handed to PowerShell base64-encoded, so question text can never become script.
/// </summary>
public sealed class WindowsToastAlert(int dashboardPort) : IClaudeDesktopAlert
{
    // Windows PowerShell's registered AppUserModelID, so the toast needs no app registration of our own.
    private const string AppId = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe";
    private const int MaxText = 200;

    /// <inheritdoc />
    public void ShowQuestion(string title, string text)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string xml = BuildToastXml(title, text, dashboardPort);
        string xmlB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(xml));
        string script =
            "$ErrorActionPreference='Stop';" +
            "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]>$null;" +
            "[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]>$null;" +
            "$d=New-Object Windows.Data.Xml.Dom.XmlDocument;" +
            $"$d.LoadXml([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{xmlB64}')));" +
            $"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{AppId}').Show([Windows.UI.Notifications.ToastNotification]::new($d))";
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

        try
        {
            var psi = new ProcessStartInfo("powershell.exe")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            foreach (string arg in new[] { "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded })
            {
                psi.ArgumentList.Add(arg);
            }

            using Process? process = Process.Start(psi);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            // No notification; the question is still on the user's devices and in the dashboard.
        }
    }

    /// <summary>Builds the toast XML; public for tests.</summary>
    public static string BuildToastXml(string title, string text, int dashboardPort)
    {
        string body = text.Length > MaxText ? string.Concat(text.AsSpan(0, MaxText), "…") : text;
        string url = $"http://127.0.0.1:{dashboardPort}/#claude-questions";
        return
            $"<toast activationType=\"protocol\" launch=\"{SecurityElement.Escape(url)}\" scenario=\"reminder\">" +
            "<visual><binding template=\"ToastGeneric\">" +
            $"<text>{SecurityElement.Escape("Claude Code is waiting: " + title)}</text>" +
            $"<text>{SecurityElement.Escape(body)}</text>" +
            "<text>Answer on your phone or click to answer here.</text>" +
            "</binding></visual>" +
            $"<actions><action content=\"Open FreeRein\" activationType=\"protocol\" arguments=\"{SecurityElement.Escape(url)}\"/></actions>" +
            "</toast>";
    }
}
