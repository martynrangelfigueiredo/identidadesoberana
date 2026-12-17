---
title: "Microsoft Security 中的域与联邦认证变更：结合 Entra ID 与 Sentinel 排查"
description: "面向 SOC 分析师的 Microsoft Security 应急响应剧本，演示如何使用 Microsoft Sentinel 和 KQL 排查 Entra ID 中的 SAML 联邦与域名变更事件。"
date: 2026-12-17
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, saml, iam, kql, soc, dfir]
nivel: Avançado
draft: false
---

> **TL;DR：** 在 Microsoft Entra ID 中修改域联邦配置（如更改 `IssuerUri`、`PassiveLogOnUri` 或 SAML 签名证书）可使攻击者为域内任意用户伪造身份断言，甚至绕过 MFA。本指南演示如何在 **Microsoft Security** 体系下结合 Microsoft Sentinel、KQL（`AuditLogs` 与 `SigninLogs`）、ITSM 核对以及 Entra ID 遏制措施开展调查。

---

## 1. 该事件意味着什么？

在 **Microsoft Security** 生态中，Microsoft Sentinel 会持续监控 `AuditLogs` 表中属于 `DirectoryManagement` 类别的域与联邦操作，例如 `Set domain authentication`、`Set federation settings on domain`、`Add domain to company` 或 `Verify domain`。

正如 [Microsoft Learn 上的 Microsoft Sentinel 内置检测目录](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) 以及 [Microsoft Entra ID SAML 联邦官方文档](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-saml-idp) 所述，一旦攻击者获取 `Global Administrator` 或 `Domain Name Administrator` 权限，便可将域信任重定向至其控制的外部身份提供商（`MITRE ATT&CK T1484.002`），从而在整个租户（Tenant）实现隐蔽持久化控制。

### 良性场景与恶意场景对比

| 场景 | 常见指标 | 判定分类 |
|---|---|---|
| **计划内 AD FS / IdP 证书轮换** | `Set federation settings on domain` 发生在维护窗口内，由已知 IAM/自动化账号发起且关联已审批工单。 | 虚假阳性（良性） |
| **计划内从 Federated 迁移至 Managed** | 由联邦认证切换为云端托管认证，且具备下线旧版 AD FS 的正式变更工单。 | 虚假阳性（良性） |
| **无变更工单下新增域或修改 `IssuerUri`** | 新的 `PassiveLogOnUri` 指向企业域之外的未知外部基础设施或 VPS。 | 严重真正阳性（`T1484.002`） |
| **由 *Service Principal* 或失陷账号发起变更** | 非工作时间从异常 IP 发起，且紧随异地登录或可疑 OAuth 授权告警之后。 | 严重真正阳性 |

---

## 2. KQL 查询提示：在 AuditLogs 中追踪域与联邦认证变更

在 Microsoft Sentinel 中接手事件后，以下查询会从 `AuditLogs` 投影更多上下文列，用于快速确认触发的域/联邦操作、发起者以及被修改属性的新旧值。

```kql
let Lookback = 7d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where OperationName has_any ("domain", "federation")
| mv-expand Target = TargetResources
| mv-expand ModProp = Target.modifiedProperties
| extend InitiatorUPN = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatorApp = tostring(InitiatedBy.app.displayName)
| extend SourceIP = tostring(InitiatedBy.user.ipAddress)
| extend DomainTarget = tostring(Target.displayName)
| extend PropName = tostring(ModProp.displayName)
| extend OldValue = tostring(ModProp.oldValue)
| extend NewValue = tostring(ModProp.newValue)
| project
    TimeGenerated,
    OperationName,
    Result,
    ResultReason,
    InitiatorUPN,
    InitiatorApp,
    SourceIP,
    DomainTarget,
    PropName,
    OldValue,
    NewValue,
    CorrelationId
| order by TimeGenerated desc
```

---

## 3. 调查路线图：5 个必查问题

### 1. 发生了什么操作？
检查 `AuditLogs` 中的 `OldValue` 与 `NewValue`：
- 是否修改了 `AuthenticationType`（`Managed` 改为 `Federated`）、`TokenSigningCertificate`、`PassiveLogOnUri` 或 `IssuerUri`？
- 是否向租户（Tenant）添加了新的自定义域名？
- 记录 `CorrelationId` 与受影响域名（`DomainTarget`）。

### 2. 是谁发起的？
核对 `InitiatorUPN`、`InitiatorApp` 与 `SourceIP`：
- 该变更是否由授权的 IAM 工程师或已知的同步 *Service Principal*（如 Microsoft Entra Connect）发起？
- 在 `SigninLogs`（若为应用则在 `AADServicePrincipalSignInLogs`）中核查发起者近期登录记录，确认源 IP 与 MFA 状态是否合规。

### 3. 该账号本应具备此权限吗？
核实发起账号的角色分配：
- 在 Entra ID 中仅 `Global Administrator` 与 `Domain Name Administrator` 有权修改域与联邦配置。
- 本次权限是通过 PIM 审批临时激活，还是长期常驻分配？

### 4. 是否有正式工单或变更记录？
联邦变更会影响全员登录，必须在 **ITSM** 系统（ServiceNow、Jira Service Management、Freshservice 或 Zendesk）中留有严格审批记录：
- 是否存在针对 SAML 证书更新、IdP 迁移或子公司域名接入的已批准变更工单？
- 核对 `NewValue` 是否与工单中登记的端点及证书完全一致。

### 5. 该会话是否合法？
验证管理员或应用的会话来源：
- 管理登录是否来自受管合规设备（`IsCompliant == true`）且使用抗钓鱼 MFA（*Passkey* / FIDO2）？
- 若无变更工单且联邦 URL 指向陌生域名，必须立即按最高级别安全事件处置。

---

## 4. 在管理门户中的排查路径

如需直接在 Microsoft Entra admin center（`entra.microsoft.com`）核查域名与联邦状态：

1. **检查自定义域名与认证类型：**
   - 路径：`Identity > Settings > Domain names`。
   - 核对所有域名的 `Authentication` 列（`Managed` 或 `Federated`），排查未知域名。
2. **核查外部身份提供商与 SAML/WS-Fed 配置：**
   - 路径：`Identity > External Identities > All identity providers`。
   - 校验已注册的 `PassiveLogOnUri`、`IssuerUri` 与签名证书。
3. **审计目录完整操作日志：**
   - 路径：`Identity > Monitoring & health > Audit logs`，筛选 `Category = DirectoryManagement`。

---

## 5. 应急响应、遏制与事后审计

如果确认域或联邦变更为未授权操作：

1. **立即回滚联邦或域名配置：**
   - 恢复合法企业 IdP 参数，或通过干净的应急账号（*Break-Glass*）借助 Microsoft Graph / PowerShell 暂时将受影响域切回 `Managed` 模式，使恶意 IdP 失效。
2. **遏制发起账号并全面排查租户：**
   - 对发起账号执行 **Revoke sessions**（撤销会话）并重置凭据，排查 *Service Principals* 下可疑的 *Client Secrets*，并审计 `Global Administrator` 成员列表。
3. **审计受影响域近期的登录会话：**
   - 在 `SigninLogs` 中运行以下 KQL 查询，排查过去 48 小时内通过联邦认证或单因素进入的会话。

```kql
let Lookback = 48h;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where AuthenticationRequirement == "singleFactorAuthentication"
    or NetworkLocationDetails has "federated"
    or TokenIssuerType != "AzureAD"
| extend Country = tostring(LocationDetails.countryOrRegion)
| extend City = tostring(LocationDetails.city)
| project
    TimeGenerated,
    UserPrincipalName,
    AppDisplayName,
    TokenIssuerType,
    ResultType,
    ConditionalAccessStatus,
    IPAddress,
    Country,
    City,
    CorrelationId
| order by TimeGenerated desc
```

---

## 6. 控制映射与合规性

| 框架 / 标准 | 关联控制项 | 实践落地 |
|---|---|---|
| **MITRE ATT&CK** | `T1484.002`（域信任修改） | 检测 SAML 联邦劫持与域级持久化后门。 |
| **NIST CSF 2.0** | `PR.AA-05`（最小权限）、`DE.CM-03`（身份监控） | 严格限制域管理角色并在 Sentinel 建立即时告警。 |
| **CIS Controls v8** | `5.4` / `6.8`（管理员账号与 RBAC） | 为 `Domain Name Administrator` 强制启用 PIM 与审批。 |
| **ISO/IEC 27001:2022** | `A.8.5`（安全身份验证）、`A.8.32`（变更管理） | 对联邦身份提供商配置实施严格变更控制。 |
| **LGPD / GDPR** | LGPD 第 46 条 / GDPR 第 32 条 | 保护身份验证信任链免遭未授权篡改。 |
