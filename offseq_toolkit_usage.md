# offseq NemesIIS 工具包使用指南

## 组件说明

| 组件 | 用途 | 运行环境 |
|------|------|----------|
| `check_nemesiis.py` | 远程暴露扫描（良性请求） | Python 3.9+，任意机器 |
| `Check-NemesIIS.ps1` | 主机侧权威补丁检查 | Windows PowerShell，需提权 |
| `hunt_iis_logs.py` | 日志狩猎（W3C + HTTPERR） | Python 3.9+，任意机器 |

---

## 1. check_nemesiis.py —— 远程暴露扫描

### 用法
```bash
# 单目标
python3 check_nemesiis.py https://www.example.com

# 批量扫描
python3 check_nemesiis.py -f targets.txt -w 32 -o results

# JSON 输出
python3 check_nemesiis.py --jsonl -f targets.txt
```

### 判定含义

| 判定 | 含义 | 建议动作 |
|------|------|----------|
| `LIKELY_EXPOSED` | 经典 ASP.NET 确认运行 | 立即运行主机侧检查 |
| `POSSIBLE_ASPNET` | 只有请求验证信号，无 IIS 证据 | 可能 WAF/代理，低优先级 |
| `ASPNET_CORE` | ASP.NET Core | 不受影响，无需处理 |
| `IIS_ONLY` | 有 IIS 无 ASP.NET | 其他站点可能仍暴露 |
| `NOT_DETECTED` | 未发现证据 | 可能被 WAF 隐藏 |
| `UNREACHABLE` | 无响应 | 检查网络 |

---

## 2. Check-NemesIIS.ps1 —— 主机侧权威检查

### 用法
```powershell
# 本地执行（需管理员）
.\Check-NemesIIS.ps1

# 远程批量
Invoke-Command -ComputerName (Get-Content hosts.txt) -FilePath .\Check-NemesIIS.ps1 |
    ConvertFrom-Json | Select-Object Host, Verdict, OS, InstalledFixKBs |
    Export-Csv nemesiis.csv -NoTypeInformation
```

### 判定含义

| 判定 | 退出码 | 含义 |
|------|--------|------|
| `PATCHED` | 0 | 所有 DLL ≥ 固定版本，无旧版本驻留 |
| `NOT_AFFECTED_PLATFORM` | 0 | 无 IIS 或无 ASP.NET |
| `VULNERABLE_UNPATCHED` | 1 | 有 DLL < 固定版本，**需立即修复** |
| `NO_FIX_AVAILABLE_REVIEW` | 2 | 该 OS build 无补丁（2012 R2 等） |
| `UNKNOWN` | 3 | 关键数据不可读（需提权） |
| `PATCHED_PENDING_RESTART` | 4 | 磁盘已补丁，需重启或回收 w3wp |

### 固定版本参考表

| Windows | .NET Framework | Update | Fixed System.Web.dll |
|---------|----------------|--------|---------------------|
| Server 2025, 11 24H2/25H2 | 3.5, 4.8.1 | KB5137282 | 2.0.50727.9192, 4.8.9366.0 |
| Server 2022 | 3.5, 4.8.1 | KB5137284 | 2.0.50727.9192, 4.8.9366.0 |
| Server 2022 | 3.5, 4.8 | KB5137287 | 2.0.50727.9192, 4.8.4813.0 |
| Server 2019, 10 1809 | 3.5, 4.8 | KB5137289 | 2.0.50727.9077, 4.8.4813.0 |
| Server 2019, 10 1809 | 3.5, 4.6.2–4.7.2 | KB5137290 | 2.0.50727.9077, 4.7.4152.0 |
| Server 2016, 10 1607 | 4.8 | KB5137295 | 4.8.4813.0 |
| Server 2016, 10 1607 | 3.5, 4.6.2–4.7.2 | KB5134786 | 2.0.50727.8990, 4.7.4152.0 |
| Server 2012 / 2012 R2 | All | **无补丁** | — |

---

## 3. hunt_iis_logs.py —— 日志狩猎

### 用法
```bash
# 扫描本地日志
python3 hunt_iis_logs.py C:\inetpub\logs\LogFiles C:\Windows\System32\LogFiles\HTTPERR --summary clients.json

# 扫描 JSON 格式的前端日志
python3 hunt_iis_logs.py frontdoor.jsonl --json-field properties.requestUri --json-client properties.clientIp

# 时间范围 + 严重度过滤
python3 hunt_iis_logs.py ./logs --since 2026-11-01 --min-severity MEDIUM -o findings.jsonl
```

### 严重度

| 级别 | 基于 |
|------|------|
| HIGH | Azure WAF 规则 + Corelight 代码注入签名 |
| MEDIUM | Corelight 可疑路径签名 |
| LOW | 异常点段、Unicode 引号、WinSxS、VB 关键字、反斜杠遍历 |

**关键**：始终包含 HTTPERR 日志，12/19 利用尝试只出现在 HTTPERR。

---

## 4. SIEM 规则

- `nemesiis_high.kql` — Microsoft Sentinel KQL
- `nemesiis_high.spl` — Splunk SPL

---

## 推荐工作流

1. `check_nemesiis.py` 批量扫描所有资产 → 找出 `LIKELY_EXPOSED`
2. 对暴露的资产运行 `Check-NemesIIS.ps1` → 确认补丁状态
3. 对未修复的资产安装对应 KB 并重启 IIS
4. 运行 `hunt_iis_logs.py` 回溯历史利用尝试
5. 导入 `nemesiis_high.kql/.spl` 到 SIEM 持续监控

---

## 参考链接

- Searchlight NemesIIS: https://www.slcyber.io/research/nemesiis
- offseq Toolkit: https://github.com/offseq/nemesiis-check
- Microsoft Advisory: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- Corelight Detections: https://github.com/corelight/cve-2026-142748