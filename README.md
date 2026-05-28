# AutoLogBlock

SQL Server SA 暴力破解自动封禁工具。监控 Windows 应用程序事件日志，自动识别针对 `sa` 账户的密码暴力破解攻击，并将攻击源 IP 段（`/16`）自动添加到 Windows 防火墙阻止规则中。

## 功能

- 每 60 秒扫描一次 Windows 应用程序事件日志
- 检测 SQL Server 中 `sa` 用户登录失败记录（EventID 18456），提取客户端 IP
- 同一 IP 在 10 分钟内出现 ≥10 次失败，自动封禁该 IP 段 (`x.x.0.0/16`)
- 单条防火墙规则上限 200 条 IP，超出自动创建 `_2`、`_3` 等多条规则
- 启动时将已有封禁列表加载到内存，后续跳过已封禁 IP，避免重复调用 PowerShell
- 自动跳过内网/保留地址（10.x, 172.16-31.x, 192.168.x, 127.x, 169.254.x, 0.x）
- **静默运行**：仅在有 IP 被封禁时才写日志，无活动时完全安静
- 日志输出到 `log/yyyy-MM-dd.txt`

## 工作原理

```
┌─────────────┐    每隔60秒    ┌─────────────────┐
│  事件日志    │ ◄──────────── │  AutoLogBlock    │
│  Application │               │  (管理员运行)     │
└──────┬──────┘               └────────┬────────┘
       │                              │
       │ Source=MSSQL*                │ IP 段累计 10+ 次
       │ 用户 'sa' 登录失败            │ 且不在内存列表中
       ▼                              ▼
┌─────────────┐              ┌─────────────────┐
│  消息过滤    │ ───► 阈值判断 ──► │  Windows 防火墙  │
│  正则提取 IP │  ≥10次/10min  │  AutoBlock_SA_*  │
└─────────────┘              └─────────────────┘
```

## 使用方法

### 下载

从 [Releases](https://github.com/winddu/AutoLogBlock/releases) 下载 `AutoLogBlock.exe`，以**管理员身份**运行。

### 自行编译

```bash
# 需要 .NET 8 SDK
dotnet publish -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish
```

### 运行

```cmd
AutoLogBlock.exe
```

无活动时无任何输出，仅当检测到攻击并封禁 IP 时才写日志。

## 配置说明

程序内的常量可在 `Program.cs` 中调整：

| 常量 | 默认值 | 说明 |
|------|--------|------|
| `RuleNameBase` | `AutoBlock_SQL_SA_Attack` | 防火墙规则名称（基础名） |
| `Threshold` | `10` | 触发封禁的次数阈值 |
| `LookbackMinutes` | `10` | 日志扫描的时间窗口（分钟） |
| `IntervalMs` | `60000` | 检查间隔（毫秒） |
| `MaxIpsPerRule` | `200` | 单条规则最大 IP 数，超出自动创建新规则 |

## 安全机制

- 防火墙规则的 `RemoteAddress` 绝不设置为空或通配符 `*`，防止误封所有 IP
- 自动排除内网/保留地址段
- PowerShell 操作带超时和错误处理，后台静默执行，无黑框弹出
- 双重校验：C# 内存校验 + PowerShell 校内验

## 防火墙规则说明

规则名为 `AutoBlock_SQL_SA_Attack`（以及 `_2`、`_3` ...），均为入站阻止规则。所有被封禁的 IP 段以 CIDR 格式（`/16`）追加到 `RemoteAddress` 列表中。

```powershell
# 查看所有封禁规则
Get-NetFirewallRule -DisplayName "AutoBlock_SQL_SA_Attack*" |
    Format-Table DisplayName, Direction, Action

# 查看某条规则封禁的 IP
Get-NetFirewallRule -DisplayName "AutoBlock_SQL_SA_Attack" |
    Get-NetFirewallAddressFilter | Select-Object RemoteAddress

# 删除所有封禁规则
Get-NetFirewallRule -DisplayName "AutoBlock_SQL_SA_Attack*" |
    Remove-NetFirewallRule
```

## 日志示例

程序启动时：
```
AutoLogBlock v1.0 - SQL Server SA 暴力破解自动封禁工具
规则: AutoBlock_SQL_SA_Attack, 阈值: 10次/10分钟, 每规则上限: 200条
已加载 2 条防火墙规则，共封禁 15 个 IP 段:
  AutoBlock_SQL_SA_Attack
  AutoBlock_SQL_SA_Attack_2
```

检测到攻击时：
```
[14:32:01] 发现 1 个 IP 达到封禁阈值
  203.0.113.45 (15次) -> 封禁 203.0.113.0/16 ...
  -> 已添加: 203.0.113.0/16
```

无活动时**完全无输出**。

## 环境要求

- Windows 7 / Windows Server 2008 R2 及以上
- SQL Server（2005 及以上版本）
- 需以管理员身份运行

## License

MIT
