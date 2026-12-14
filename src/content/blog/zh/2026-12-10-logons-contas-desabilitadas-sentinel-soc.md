---
title: "Microsoft Security 中的已禁用账号登录尝试：结合 Entra ID 与 Sentinel 排查"
description: "面向 SOC 分析师的 Microsoft Security 应急响应剧本，演示如何使用 Microsoft Sentinel 和 KQL 排查针对 Entra ID 已禁用账号的源 IP 登录扫描。"
date: 2026-12-10
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, threat-hunting, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR：** Microsoft Entra ID 中已禁用的离职员工账号可充当高保真被动诱饵传感器。当同一个 IP 在多个账号上连续触发 `50057`（*User account is disabled*）错误时，通常意味着攻击者正在使用历史泄露库进行撞库或密码喷洒。本指南演示如何在 **Microsoft Security** 生态下结合 Microsoft Sentinel、KQL（`SigninLogs`）、ITSM 核对与 Entra ID 遏制措施开展调查。

---

## 1. 该事件意味着什么？

在 **Microsoft Security** 体系中，Microsoft Sentinel 会监控 `SigninLogs` 表中在短时间内针对已禁用目录账号反复触发 `ResultType == "50057"` 的源 IP。

正如 [Microsoft Learn 上的 Microsoft Sentinel 内置检测目录](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) 以及 [Microsoft Entra ID 官方错误代码参考](https://learn.microsoft.com/en-us/entra/identity/platform/reference-error-codes) 所述，合法用户极少同时尝试登录数十个已停用账号，此类模式通常指向基于泄露凭据库的自动化扫描（`MITRE ATT&CK T1110.004` 撞库 / `T1110.003` 密码喷洒）。

### 良性场景与恶意场景对比

| 场景 | 常见指标 | 判定分类 |
|---|---|---|
| **离职员工遗留设备或缓存脚本** | 仅 1 个已禁用账号从已知企业/VPN IP 或旧设备持续上报 `50057`。 | 虚假阳性（良性——清理本地缓存凭据） |
| **第三方应用同步已停用账号** | 已批准的 SaaS 服务从供应商固定 IP 轮询近期停用的特定账号。 | 虚假阳性（良性——完善 JML 离职流程） |
| **外部 IP 批量扫描多个已禁用 UPN** | 同一 `IPAddress`（VPS、商业 VPN 或代理）命中 3 个以上不同账号的 `ResultType == "50057"`。 | 真正阳性（`T1110.003` / `T1110.004`） |
| **同一 IP 既命中禁用账号又命中活跃账号** | 同一 `IPAddress` 在离职账号触发 `50057`，同时在在职账号触发 `0` 或 `50076`（需 MFA）。 | 严重真正阳性（活跃账号密码已泄露） |

---

## 2. KQL 查询提示：在 SigninLogs 中关联访问已禁用账号的源 IP

在 Microsoft Sentinel 中接手事件后，以下查询按 `IPAddress` 聚合 `SigninLogs` 中的 `50057` 事件，直观呈现受影响账号数量、目标应用与来源地区。

```kql
let Lookback = 24h;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where ResultType == "50057"
| extend Country = tostring(LocationDetails.countryOrRegion)
| extend City = tostring(LocationDetails.city)
| summarize
    AttemptCount = count(),
    DistinctAccounts = dcount(UserPrincipalName),
    TargetedUsers = make_set(UserPrincipalName, 20),
    AppsTargeted = make_set(AppDisplayName, 10),
    Countries = make_set(Country, 5),
    Cities = make_set(City, 5),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by IPAddress
| where DistinctAccounts >= 2 or AttemptCount >= 5
| order by DistinctAccounts desc, AttemptCount desc
```

---

## 3. 调查路线图：5 个必查问题

### 1. 发生了什么操作？
核实该 `IPAddress` 是否仅触发了 `50057`，还是对其他账号产生了不同响应：
- 同一 IP 是否存在 `ResultType == "0"`（登录成功）或 `50076`（等待 MFA——说明密码已正确匹配！）？
- 使用了何种客户端（`ClientAppUsed` / `UserAgent`，如现代浏览器、`python-requests` 或旧版协议）？

### 2. 是谁发起的？
评估 `IPAddress` 的基础设施属性：
- 该 IP 是否归属云主机/VPS、匿名 VPN 出口或异常住宅网络？
- `UserAgent` 与请求频率是否呈现自动化批量特征？

### 3. 账号与防御基线是否正常？
确认受影响账号与租户（Tenant）边界防护状态：
- 所有离职员工账号是否均已设置 `AccountEnabled == false` 并撤销现有会话？
- 租户是否已启用 *Microsoft Entra Password Protection* 与 *Smart Lockout*？

### 4. 是否有正式工单或变更记录？
若仅涉及单个账号，请与 **ITSM** 平台（ServiceNow、Jira Service Management、Freshservice 或 Zendesk）核对：
- 近期是否有该员工的离职回收工单，且存在未归还设备或后台脚本缓存？
- 若同一外部 IP 命中多个已禁用 UPN，则不存在合理业务依据。

### 5. 该会话是否合法？
核实同一 IP 是否成功建立了任何活跃会话：
- 一旦该 IP 在任意活跃账号上取得 `ResultType == "0"`，即意味着对应密码及潜在令牌已失陷。

---

## 4. 在管理门户中的排查路径

如需直接在 Microsoft Entra admin center（`entra.microsoft.com`）核查：

1. **按错误代码筛选登录日志：**
   - 路径：`Identity > Monitoring & health > Sign-in logs`。
   - 先筛选 `Sign-in error code` = `50057` 定位可疑 IP，再清除错误代码筛选并仅按该 `IP address` 过滤，以查看该 IP 的全部尝试（含成功登录）。
2. **核查已禁用账号状态：**
   - 路径：`Identity > Users > All users`，确认 `Account enabled` 为 `No`。
3. **检查暴力破解与风险检测：**
   - 路径：`Protection > Identity Protection > Risky users` 与 `Risk detections`。

---

## 5. 应急响应、遏制与事后审计

如果同一 IP 同时触及活跃账号或完成任意登录：

1. **立即排查该 IP 在过去 48 小时内的全部登录结果：**
   - 在 `SigninLogs` 中运行以下查询，列出该可疑 IP 产生的所有状态码（`0`、`50076`、`50126`、`50057`）。

```kql
let SuspectIP = "198.51.100.42";
let Lookback = 48h;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where IPAddress == SuspectIP
| project
    TimeGenerated,
    UserPrincipalName,
    AppDisplayName,
    ClientAppUsed,
    ResultType,
    ResultDescription,
    ConditionalAccessStatus,
    AuthenticationRequirement,
    UserAgent,
    CorrelationId
| order by TimeGenerated desc
```

2. **遏制密码已命中的活跃账号（`0` 或 `50076`）：**
   - 在 Entra ID 中立即执行 **Revoke sessions**（撤销会话）、强制重置密码并核查 MFA 注册方式。
3. **封禁恶意源 IP：**
   - 若确认属于纯攻击基础设施（VPS/匿名代理），可在条件访问中将其加入受阻 *Named Location*。

---

## 6. 控制映射与合规性

| 框架 / 标准 | 关联控制项 | 实践落地 |
|---|---|---|
| **MITRE ATT&CK** | `T1110.003`（密码喷洒）、`T1110.004`（撞库） | 利用已禁用账号作为早期扫描感知信号。 |
| **NIST CSF 2.0** | `DE.CM-03`（身份监控）、`RS.AN-03`（事件分析） | 将 `50057` 告警与同源 IP 的成功登录进行关联分析。 |
| **CIS Controls v8** | `5.3`（停用账号）/ `8.5`（详细审计日志） | 严格落实 JML 离职停用并保留 `SigninLogs`。 |
| **ISO/IEC 27001:2022** | `A.5.18`（访问权限）、`A.8.16`（活动监控） | 审计针对非活跃身份的异常访问尝试。 |
| **LGPD / GDPR** | LGPD 第 46 条 / GDPR 第 32 条 | 防范利用泄露凭据实施未授权访问。 |

