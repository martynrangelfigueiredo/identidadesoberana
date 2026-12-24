---
title: "Microsoft Security 中的新设备注册：结合 Entra ID 与 Sentinel 开展调查"
description: "面向 SOC 分析师的 Microsoft Security 应急响应剧本，演示如何使用 Microsoft Sentinel 和 KQL 排查 Entra ID 中的可疑设备注册与 PRT 颁发事件。"
date: 2026-12-24
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, device-management, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR：** 当攻击者成功将自控设备注册到 Microsoft Entra ID（BYOD 或 *Entra Joined*）时，即可获得持久化的主刷新令牌（*Primary Refresh Token*, PRT）并绕过设备准入限制。本指南演示如何在 **Microsoft Security** 生态下结合 Microsoft Sentinel、KQL（`AuditLogs` 与 `SigninLogs`）、ITSM 核对及 Entra ID 遏制措施开展调查。

---

## 1. 该事件意味着什么？

在 **Microsoft Security** 体系中，Microsoft Sentinel 会监控 `AuditLogs` 表中属于 `Device` 和 `DirectoryManagement` 类别的操作（如 `Add registered device`、`Add device` 或 `Update device`），以捕获新终端接入目录的行为。

正如 [Microsoft Learn 上的 Microsoft Sentinel 内置检测目录](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) 以及 [Microsoft Entra ID 设备管理官方文档](https://learn.microsoft.com/en-us/entra/identity/devices/manage-stale-devices) 所述，若条件访问仅要求设备已注册而不强制 Intune 合规，或未限制普通用户的设备加入权限，攻击者便可能注册自己的云虚拟机（`MITRE ATT&CK T1098` / `T1550`）以保持长期访问。

### 良性场景与恶意场景对比

| 场景 | 常见指标 | 判定分类 |
|---|---|---|
| **企业 Autopilot / Intune 标准纳管** | 注册请求来自企业内网或合法 MDM 流程，设备状态为 `Managed` / `Compliant`。 | 虚假阳性（良性） |
| **员工更换企业手机 / 已批准 BYOD** | 工作时间从员工常见 IP 完成单台 iOS/Android 注册，且已通过 MFA 验证。 | 虚假阳性（良性） |
| **同一用户短时间注册多台设备** | 普通员工在几分钟内从 VPS 或匿名 VPN IP 连续注册 3 台以上 Linux/Windows 主机。 | 严重真正阳性（`T1098`） |
| **紧随异常登录或 AitM 钓鱼后的设备注册** | 在触发异地登录或令牌重放告警后几分钟内，新增未受管个人设备。 | 严重真正阳性 |

---

## 2. KQL 查询提示：在 AuditLogs 中追踪新设备注册事件

在 Microsoft Sentinel 中接手事件后，以下查询会从 `AuditLogs` 投影更多上下文列，用于快速确认发起用户、设备名称、`DeviceId`、源 IP 及 `CorrelationId`。

```kql
let Lookback = 7d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where OperationName in ("Add registered device", "Add device", "Update device")
| mv-expand Target = TargetResources
| mv-expand ModProp = Target.modifiedProperties
| extend InitiatorUPN = tostring(InitiatedBy.user.userPrincipalName)
| extend SourceIP = tostring(InitiatedBy.user.ipAddress)
| extend DeviceName = tostring(Target.displayName)
| extend DeviceId = tostring(Target.id)
| extend PropName = tostring(ModProp.displayName)
| extend NewValue = tostring(ModProp.newValue)
| project
    TimeGenerated,
    OperationName,
    Result,
    ResultReason,
    InitiatorUPN,
    SourceIP,
    DeviceName,
    DeviceId,
    PropName,
    NewValue,
    CorrelationId
| order by TimeGenerated desc
```

---

## 3. 调查路线图：5 个必查问题

### 1. 发生了什么操作？
核实 `AuditLogs` 中创建的对象类型：
- 操作是 `Add registered device`（BYOD / Workplace Join）还是 `Add device`（Entra Joined / Hybrid）？
- `NewValue` 中显示的操作系统与 `DeviceName` 是什么？
- 记录 `DeviceId` 与 `CorrelationId` 以便关联后续登录。

### 2. 是谁发起的？
检查 `InitiatorUPN` 与 `SourceIP`：
- 受影响用户是否拥有高权限角色，或访问财务/研发核心系统？
- `SourceIP` 是否归属云主机（VPS）或与员工常驻地明显不符？
- 该用户在 Entra ID 中当前已挂接了多少台活跃设备？

### 3. 该账号本应具备此权限吗？
评估租户（Tenant）的设备治理策略：
- 在 **Device settings** 中，是否允许所有普通用户加入设备（`Users may join devices = All`），还是仅限 IT 团队？
- 注册或加入设备是否强制要求 MFA（`Require Multifactor Authentication to register or join devices`）？

### 4. 是否有正式工单或变更记录？
将 `InitiatorUPN` 与 `DeviceName` 与 **ITSM** 系统（ServiceNow、Jira Service Management、Freshservice 或 Zendesk）进行核对：
- 是否存在新笔记本电脑发放、设备更换或新员工入职工单？
- 主机名或序列号是否与 Intune 或资产台账一致？

### 5. 该会话是否合法？
在 `SigninLogs` 中排查设备注册前的那次登录会话：
- 注册前的认证是否来自已合规受管设备（`IsCompliant == true`）及抗钓鱼 MFA，还是来自陌生未合规浏览器？

---

## 4. 在管理门户中的排查路径

如需直接在 Microsoft Entra admin center（`entra.microsoft.com`）核查设备与全局策略：

1. **查看设备详细信息：**
   - 路径：`Identity > Devices > All devices`。
   - 按 `DeviceName` 或 `DeviceId` 检索，核对 `Join type`、`OS`、`MDM`（Intune 纳管或 `None`）、`Compliant` 与注册时间。
2. **核查用户关联的全部设备：**
   - 路径：`Identity > Users > All users > [用户] > Devices`。
   - 排查是否存在重复设备或与员工岗位不符的操作系统。
3. **检查租户设备全局设置：**
   - 路径：`Identity > Devices > Device settings`。
   - 核实 **Users may join devices**、**Maximum number of devices per user** 与 **Require MFA to register or join devices**。

---

## 5. 应急响应、遏制与事后审计

如果确认该设备注册属于未授权行为：

1. **在 Entra ID 中立即禁用并删除设备：**
   - 在 `Identity > Devices > All devices > [设备]` 中立即点击 **Disable**（保留证据后再执行 **Delete**），此举会立即使该硬件持有的 *Primary Refresh Token*（PRT）失效。
2. **遏制用户账号：**
   - 对目标用户执行 **Revoke sessions**（撤销会话）、重置密码并核查已注册的 MFA 方式。
3. **审计来自可疑 `DeviceId` 的所有登录：**
   - 在 `SigninLogs` 中运行以下 KQL 查询，替换 `AuditLogs` 中提取到的 `DeviceId`，排查该恶意设备访问过哪些应用。

```kql
let SuspectDeviceId = "00000000-0000-0000-0000-000000000000";
let Lookback = 7d;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where tostring(DeviceDetail.deviceId) == SuspectDeviceId
| extend Country = tostring(LocationDetails.countryOrRegion)
| extend City = tostring(LocationDetails.city)
| project
    TimeGenerated,
    UserPrincipalName,
    AppDisplayName,
    ResourceDisplayName,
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
| **MITRE ATT&CK** | `T1098`（账号操纵）、`T1550`（使用替代认证材料） | 检测利用未授权设备注册获取 PRT 持久化的行为。 |
| **NIST CSF 2.0** | `PR.AA-03`（访问控制）、`DE.CM-03`（身份监控） | 限制设备加入权限并在 `AuditLogs` 持续告警。 |
| **CIS Controls v8** | `1.1`（资产清单）/ `6.5`（注册强制 MFA） | 阻断未受管设备接入并强制设备注册前完成 MFA。 |
| **ISO/IEC 27001:2022** | `A.8.1`（用户终端设备）、`A.8.5`（安全身份验证） | 确保仅合规授权终端能够访问企业应用。 |
| **LGPD / GDPR** | LGPD 第 46 条 / GDPR 第 32 条 | 防止未授权外部硬件长期访问受保护的企业数据。 |
