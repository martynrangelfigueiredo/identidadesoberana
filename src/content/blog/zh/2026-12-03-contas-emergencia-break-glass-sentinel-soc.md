---
title: "Microsoft Security 中的应急访问账号：结合 Entra ID 与 Sentinel 的排查指南"
description: "面向 SOC 分析师的 Microsoft Security 应急响应剧本，演示如何使用 Microsoft Sentinel 和 KQL 排查 Entra ID 应急访问账号（Break-Glass）的登录或变更事件。"
date: 2026-12-03
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, pam, iam, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR：** Microsoft Entra ID 中的应急访问账号（*Break-Glass Accounts*）拥有 `Global Administrator` 权限，且通常豁免条件访问策略以防止租户（Tenant）被完全锁死。任何针对此类账号的登录或修改都必须立即排查。本指南演示如何在 **Microsoft Security** 生态下结合 Microsoft Sentinel、KQL（`SigninLogs` 与 `AuditLogs`）、ITSM 核对以及 Entra ID 遏制措施开展调查。

---

## 1. 该事件意味着什么？

在 **Microsoft Security** 体系中，Microsoft Sentinel 会持续监控 `SigninLogs` 与 `AuditLogs` 表中涉及指定应急账号（专用于联邦认证或 MFA 重大故障场景的 `*.onmicrosoft.com` 本地账号）的任何活动。

正如 [Microsoft Learn 上的 Microsoft Sentinel 内置检测目录](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) 和 [Microsoft Entra ID 应急访问账号官方文档](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access) 所述，由于这类账号拥有永久最高权限且不受常规策略限制，任何计划外的使用都可能意味着整个租户面临被接管的高危风险（`MITRE ATT&CK T1078.004` / `T1098`）。

### 良性场景与恶意场景对比

| 场景 | 常见指标 | 判定分类 |
|---|---|---|
| **定期灾难恢复 (DR) 演练测试** | 在已批准的变更窗口内，存在 IAM 团队提交的工单，源 IP 为已知企业/PAM 堡垒机，测试后立即注销。 | 虚假阳性（良性） |
| **联邦 IdP 或 MFA 故障期间的应急启用** | 存在正在处置的 Sev1/P1 故障工单，由 IT 与安全负责人协同启用以恢复管理访问。 | 虚假阳性（合法危机处置） |
| **来自外部的登录尝试或密码喷洒** | 来自外部 IP、VPS 或未知网络的大量失败尝试（`ResultType` 50126 或 50053）指向应急账号。 | 真正阳性（攻击告警） |
| **无工单或非窗口期的成功登录** | `ResultType == "0"` 且随后在 `AuditLogs` 中出现创建账号、修改条件访问或新增 MFA 方式的操作。 | 严重真正阳性（`T1078.004`） |

---

## 2. KQL 查询提示：在 SigninLogs 中监控应急访问账号登录

在 Microsoft Sentinel 中接手事件后，以下查询会从 `SigninLogs` 投影更多上下文列，用于快速确认登录状态、结果代码（`ResultType`）、源 IP、地理位置以及关联追踪用的 `CorrelationId`。

```kql
let Lookback = 7d;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where UserPrincipalName has "breakglass" or UserPrincipalName has "emergency"
| extend Country = tostring(LocationDetails.countryOrRegion)
| extend City = tostring(LocationDetails.city)
| extend DeviceOS = tostring(DeviceDetail.operatingSystem)
| project
    TimeGenerated,
    UserPrincipalName,
    AppDisplayName,
    ResultType,
    ResultDescription,
    ConditionalAccessStatus,
    AuthenticationRequirement,
    IPAddress,
    Country,
    City,
    DeviceOS,
    UserAgent,
    CorrelationId
| order by TimeGenerated desc
```

---

## 3. 调查路线图：5 个必查问题

### 1. 发生了什么操作？
在 `SigninLogs` 中核实该事件是失败/被拦截的尝试，还是已成功登录（`ResultType == "0"`）：
- 若 `ResultType == "0"`，请立即检查 `AuditLogs`，排查登录后是否发生了创建用户、分配特权角色或修改策略的行为。
- 记录 `CorrelationId` 与 `UniqueTokenIdentifier`。

### 2. 是谁发起的？
由于应急账号通常仅由密码保险库或 PAM 系统严格托管：
- 分析 `IPAddress`、`LocationDetails` 与 `UserAgent`。
- 在密码保险库 / PAM 系统中核查是谁签出（Check-out）了该账号的凭据或 FIDO2 *Passkey*。

### 3. 该账号的配置是否符合安全基线？
确认应急账号本身的保护状态：
- 是否采用强认证方式（如 FIDO2 *Passkey* 或保险库托管并轮换的高强度密码），而非简单口令？
- 是否配置为纯粹的目录本地账号（`*.onmicrosoft.com`），不依赖外部联邦 IdP？

### 4. 是否有正式工单或变更记录？
将事件精确时间戳与 **ITSM** 平台（ServiceNow、Jira Service Management、Freshservice 或 Zendesk）进行交叉核对：
- 当天该时段是否有已批准的灾难恢复演练变更工单？
- 或者是否存在正在处置中的 P1/Sev1 重大故障工单？

### 5. 该会话是否合法？
与 IAM 团队及账号保管负责人直接核实会话真实性：
- 源 IP 是否归属受加固的特权管理工作站（*PAW*）或授权 PAM 跳板机？
- 若无人认领该操作，应立即按租户最高级别沦陷事件启动响应。

---

## 4. 在管理门户中的排查路径

如需直接在 Microsoft Entra admin center（`entra.microsoft.com`）核查账号历史与角色状态：

1. **查看应急账号登录历史：**
   - 路径：`Identity > Users > All users > [应急账号] > Sign-in logs`。
   - 检查交互式与非交互式登录记录以及 `Authentication Details`。
2. **审计该账号执行的变更操作：**
   - 路径：`Identity > Monitoring & health > Audit logs`。
   - 在 `Initiated by` 中按应急账号 UPN 筛选。
3. **核对认证方式与激活角色：**
   - 在账号详情页检查 `Authentication methods` 与 `Assigned roles`，确认未被添加未知验证方式。

---

## 5. 应急响应、遏制与事后审计

如果确认应急账号被未授权使用或篡改：

1. **立即撤销会话并轮换凭据：**
   - 在 Microsoft Entra admin center（`Users > [应急账号]`）中立即执行 **Revoke sessions**（撤销会话）；若存在另一组安全的备用应急账号，可临时禁用该账号登录，并在 PAM 保险库中彻底轮换密码与 FIDO2 密钥。
2. **审计登录后的所有管理操作：**
   - 在 `AuditLogs` 中运行以下 KQL 查询，列出过去 48 小时内由该账号发起或以其为目标的所有操作。

```kql
let Lookback = 48h;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where tostring(InitiatedBy.user.userPrincipalName) has "breakglass"
    or tostring(TargetResources) has "breakglass"
| project
    TimeGenerated,
    OperationName,
    Category,
    Result,
    ResultReason,
    InitiatedBy,
    TargetResources,
    CorrelationId
| order by TimeGenerated desc
```

3. **排查租户级持久化后门：**
   - 重点检查事件时间窗口内新增的 *App Registrations*、向 *Service Principals* 添加的 *Client Secrets*、新邀请的 `#EXT#` 来宾账号以及条件访问策略变更。

---

## 6. 控制映射与合规性

| 框架 / 标准 | 关联控制项 | 实践落地 |
|---|---|---|
| **MITRE ATT&CK** | `T1078.004`（云账号）、`T1098`（账号操纵） | 对最高权限应急账号实施实时监控与告警。 |
| **NIST CSF 2.0** | `PR.AA-05`（最小权限）、`DE.CM-03`（身份监控） | 受控保管应急凭据并在 Sentinel 建立即时检测。 |
| **CIS Controls v8** | `5.4` / `6.8`（特权账号分离） | 严格区分日常运维账号与受审计的应急访问账号。 |
| **ISO/IEC 27001:2022** | `A.8.2`（特权访问权限） | 确保每次应急启用均在 ITSM 与 SIEM 中可追溯。 |
| **LGPD / GDPR** | LGPD 第 46 条 / GDPR 第 32 条 | 保护最高管理控制平面免遭未授权访问。 |

