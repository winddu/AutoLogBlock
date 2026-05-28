using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;


namespace AutoLogBlock;

class Program
{
    private const string RuleNameBase = "AutoBlock_SQL_SA_Attack";
    private const int Threshold = 10;
    private const int LookbackMinutes = 10;
    private const int IntervalMs = 60000;
    private const int MaxIpsPerRule = 200;
    private static readonly TimeSpan PowershellTimeout = TimeSpan.FromSeconds(30);

    private static string LogDir => Path.Combine(AppContext.BaseDirectory, "log");
    private static readonly object LogLock = new();

    private static readonly Regex IpRegex = new(
        @"\[(?:客户端|CLIENT):\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly HashSet<string> PrivateSubnetPrefixes = new()
    {
        "0.", "127.", "10.", "192.168.", "169.254.",
    };

    private static readonly HashSet<string> _blockedSubnets = new(StringComparer.OrdinalIgnoreCase);
    private static readonly List<string> _ruleNames = new();
    private static int _totalChecks;

    static Program()
    {
        for (var i = 16; i <= 31; i++)
            PrivateSubnetPrefixes.Add($"172.{i}.");
    }

    static void Main()
    {
        if (!IsElevated)
        {
            LogError("请以管理员身份运行此程序。");
            Environment.Exit(1);
        }

        Log("AutoLogBlock v1.0 - SQL Server SA 暴力破解自动封禁工具");
        Log($"规则: {RuleNameBase}, 阈值: {Threshold}次/{LookbackMinutes}分钟, 每规则上限: {MaxIpsPerRule}条");

        LoadExistingRule();

        CheckAndBlock();

        using var timer = new System.Timers.Timer(IntervalMs);
        timer.Elapsed += (_, _) => CheckAndBlock();
        timer.Start();

        using var exitEvent = new System.Threading.ManualResetEvent(false);
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            exitEvent.Set();
        };
        Console.WriteLine("运行中 (仅封禁时写日志)...");
        exitEvent.WaitOne();
    }

    static bool IsElevated =>
        new WindowsPrincipal(WindowsIdentity.GetCurrent())
            .IsInRole(WindowsBuiltInRole.Administrator);

    static void Log(string msg)
    {
        Console.WriteLine(msg);
        WriteLogFile(msg);
    }

    static void LogError(string msg)
    {
        Console.Error.WriteLine(msg);
        WriteLogFile(msg);
    }

    static void WriteLogFile(string msg)
    {
        try
        {
            Directory.CreateDirectory(LogDir);
            var path = Path.Combine(LogDir, $"{DateTime.Now:yyyy-MM-dd}.txt");
            lock (LogLock)
            {
                File.AppendAllText(path, $"{DateTime.Now:HH:mm:ss} {msg}{Environment.NewLine}", Encoding.UTF8);
            }
        }
        catch { }
    }

    static void LoadExistingRule()
    {
        var script = $@"
$rules = Get-NetFirewallRule -DisplayName '{RuleNameBase}*' -ErrorAction SilentlyContinue | Sort-Object DisplayName
if (-not $rules) {{
    Write-Output 'NOT_FOUND'
    return
}}
foreach ($r in $rules) {{
    $addrs = @(($r | Get-NetFirewallAddressFilter).RemoteAddress)
    if (-not $addrs -or $addrs.Count -eq 0 -or $addrs -eq '*') {{
        continue
    }}
    Write-Output ('[RULE]' + $r.DisplayName)
    Write-Output ('[COUNT]' + $addrs.Count)
    foreach ($a in $addrs) {{
        Write-Output $a
    }}
}}
";
        var output = RunPowershell(script);

        if (output == "NOT_FOUND" || string.IsNullOrWhiteSpace(output))
        {
            Log("防火墙规则不存在，首次封禁时将自动创建");
            return;
        }

        var lines = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        string? currentRule = null;
        var lineCount = 0;

        foreach (var lineStr in lines)
        {
            var t = lineStr.Trim();
            if (t.StartsWith("[RULE]"))
            {
                currentRule = t[6..];
                _ruleNames.Add(currentRule);
                continue;
            }
            if (t.StartsWith("[COUNT]")) { lineCount = int.Parse(t[7..]); continue; }
            if (t.Contains('/'))
            {
                _blockedSubnets.Add(t);
            }
        }

        if (_ruleNames.Count > 0)
        {
            Log($"已加载 {_ruleNames.Count} 条防火墙规则，共封禁 {_blockedSubnets.Count} 个 IP 段:");
            foreach (var r in _ruleNames)
                Log($"  {r}");
        }
    }

    static void CheckAndBlock()
    {
        try
        {
            _totalChecks++;
            var ipCounts = AnalyzeEventLog();

            var toBlock = ipCounts
                .Where(kv => kv.Value >= Threshold)
                .Select(kv => (kv.Key, kv.Value, Subnet: ToSubnet16(kv.Key)))
                .Where(x => !_blockedSubnets.Contains(x.Subnet))
                .ToList();

            if (toBlock.Count == 0)
                return;

            var stamp = DateTime.Now.ToString("HH:mm:ss");
            Log($"[{stamp}] 发现 {toBlock.Count} 个 IP 达到封禁阈值");

            foreach (var (ip, count, subnet) in toBlock)
            {
                Log($"  {ip} ({count}次) -> 封禁 {subnet} ...");
                var result = BlockIP(ip, subnet);
                Log($"  -> {result}");

                if (!result.Contains("跳过") && !result.Contains("SAFETY"))
                    _blockedSubnets.Add(subnet);
            }
        }
        catch (Exception ex)
        {
            LogError($"[!] 错误: {ex.Message}");
        }
    }

    static Dictionary<string, int> AnalyzeEventLog()
    {
        var since = DateTime.Now.AddMinutes(-LookbackMinutes);
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var log = new EventLog("Application");
            var entries = log.Entries
                .Cast<EventLogEntry>()
                .Where(e => e.TimeGenerated >= since)
                .Where(e => e.Source.StartsWith("MSSQL", StringComparison.OrdinalIgnoreCase))
                .Select(e => new { e, msg = e.Message ?? "" })
                .Where(x =>
                    (x.msg.Contains("用户 'sa' 登录失败", StringComparison.OrdinalIgnoreCase) ||
                     x.msg.Contains("Login failed for user 'sa'", StringComparison.OrdinalIgnoreCase)))
                .Select(x => new { x.e, match = IpRegex.Match(x.msg) })
                .Where(x => x.match.Success)
                .ToList();

            foreach (var item in entries)
            {
                var ip = item.match.Groups[1].Value;
                if (!IsValidPublicIP(ip))
                    continue;

                counts.TryGetValue(ip, out var c);
                counts[ip] = c + 1;
            }
        }
        catch (Exception ex)
        {
            LogError($"[!] 读取事件日志失败: {ex.Message}");
        }

        return counts;
    }

    static string ToSubnet16(string ip)
    {
        var parts = ip.Split('.');
        return $"{parts[0]}.{parts[1]}.0.0/16";
    }

    static bool IsValidPublicIP(string ip)
    {
        if (string.IsNullOrEmpty(ip))
            return false;

        var parts = ip.Split('.');
        if (parts.Length != 4)
            return false;

        if (!parts.All(p => byte.TryParse(p, out _)))
            return false;

        foreach (var prefix in PrivateSubnetPrefixes)
            if (ip.StartsWith(prefix))
                return false;

        return true;
    }

    static string BlockIP(string ip, string subnet)
    {
        if (!IsValidPublicIP(ip))
            return $"跳过内网/保留地址: {subnet}";

        var targetRule = _ruleNames.Count > 0 ? _ruleNames[^1] : "";
        var script = BuildScript(subnet, targetRule);
        var output = RunPowershell(script);

        if (output.Contains("ALREADY_EXISTS", StringComparison.OrdinalIgnoreCase))
            return $"已存在: {subnet}";

        if (output.Contains("ADDED", StringComparison.OrdinalIgnoreCase))
        {
            if (!_ruleNames.Contains(targetRule))
                _ruleNames.Add(targetRule);
            return $"已添加: {subnet}";
        }

        if (output.Contains("CREATED", StringComparison.OrdinalIgnoreCase))
        {
            var ruleName = targetRule;
            // extract rule name from output if it's a new rule
            var idx = output.IndexOf("RULE:", StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
                ruleName = output[(idx + 5)..].Trim();
            if (!string.IsNullOrEmpty(ruleName) && !_ruleNames.Contains(ruleName))
                _ruleNames.Add(ruleName);
            return $"已创建{(ruleName != targetRule ? ruleName : "")}: {subnet}";
        }

        if (output.Contains("FULL", StringComparison.OrdinalIgnoreCase))
        {
            // current rule is full, create new one
            var nextIdx = _ruleNames.Count + 1;
            var newRule = $"{RuleNameBase}_{nextIdx}";
            _ruleNames.Add(newRule);

            var retryScript = BuildScript(subnet, newRule);
            var retryOutput = RunPowershell(retryScript);
            if (retryOutput.Contains("CREATED", StringComparison.OrdinalIgnoreCase))
                return $"已创建 {newRule}: {subnet}";
            if (retryOutput.Contains("ADDED", StringComparison.OrdinalIgnoreCase))
                return $"已添加至 {newRule}: {subnet}";
            return $"{newRule}: {retryOutput}";
        }

        return output;
    }

    static string BuildScript(string subnet, string targetRule)
    {
        var isNew = string.IsNullOrEmpty(targetRule) || !_ruleNames.Contains(targetRule);
        var ruleName = isNew ? RuleNameBase : targetRule;

        if (isNew)
        {
            return $@"
$ruleName = '{ruleName}'
$newSubnet = '{subnet}'
try {{
    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Block -RemoteAddress $newSubnet -Protocol Any -Description 'Auto blocked by AutoLogBlock - SQL SA brute force' -ErrorAction Stop | Out-Null
    Write-Output ('CREATED RULE:' + $ruleName)
}}
catch {{
    Write-Error $_.Exception.Message
}}
";
        }

        return $@"
$ruleName = '{ruleName}'
$newSubnet = '{subnet}'
$maxIps = {MaxIpsPerRule}
try {{
    $rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop
    $addrs = @(($rule | Get-NetFirewallAddressFilter).RemoteAddress)

    if (-not $addrs -or $addrs.Count -eq 0 -or $addrs -eq '*') {{
        Write-Error 'SAFETY_FAIL: 现有规则 RemoteAddress 为空或通配符，请手动修复规则后再运行'
        return
    }}

    if ($addrs -contains $newSubnet) {{
        Write-Output 'ALREADY_EXISTS'
        return
    }}

    if ($addrs.Count -ge $maxIps) {{
        Write-Output 'FULL'
        return
    }}

    $newList = $addrs + $newSubnet
    Set-NetFirewallRule -DisplayName $ruleName -RemoteAddress $newList -ErrorAction Stop
    Write-Output 'ADDED'
}}
catch {{
    Write-Error $_.Exception.Message
}}
";
    }

    static string RunPowershell(string script)
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"abl_{Guid.NewGuid():N}.ps1");
        try
        {
            File.WriteAllText(tempFile, script, Encoding.UTF8);

            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{tempFile}\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };

            using var proc = Process.Start(psi);
            if (proc == null)
                return "无法启动 PowerShell";

            if (!proc.WaitForExit((int)PowershellTimeout.TotalMilliseconds))
            {
                proc.Kill();
                return "PowerShell 执行超时";
            }

            var stdout = proc.StandardOutput.ReadToEnd().Trim();
            var stderr = proc.StandardError.ReadToEnd().Trim();

            if (proc.ExitCode != 0 && !string.IsNullOrEmpty(stderr))
                return $"PowerShell 错误: {stderr}";

            return string.IsNullOrEmpty(stdout) ? "(无输出)" : stdout;
        }
        finally
        {
            try { File.Delete(tempFile); } catch { }
        }
    }
}
