---
title: "New Device Registrations in Microsoft Security: Investigating with Entra ID and Sentinel"
description: "Microsoft Security playbook for SOC analysts to investigate suspicious device registrations and PRT issuance in Entra ID using Microsoft Sentinel and KQL."
date: 2026-12-24
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, device-management, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR:** When an attacker registers their own device in Microsoft Entra ID (BYOD or *Entra Joined*), they can obtain a persistent *Primary Refresh Token* (PRT) and satisfy device-based checks. This playbook walks through investigating device registration events in **Microsoft Security** using Microsoft Sentinel, KQL (`AuditLogs` and `SigninLogs`), ITSM correlation, and containment.

---

## 1. What does this incident mean?

Within the **Microsoft Security** ecosystem, Microsoft Sentinel monitors `AuditLogs` for `Device` and `DirectoryManagement` operations such as `Add registered device`, `Add device`, or `Update device`, flagging when new endpoints are enrolled in the directory.

As documented in the [Microsoft Sentinel built-in threat detection catalog on Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) and the official [Microsoft Entra ID device management guide](https://learn.microsoft.com/en-us/entra/identity/devices/manage-stale-devices), if Conditional Access only checks for registration without Intune compliance—or if device join permissions remain open—an attacker can register a rogue VM (`MITRE ATT&CK T1098` / `T1550`) to maintain persistent access.

### Benign vs. malicious scenarios

| Scenario | Common Indicators | Classification |
|---|---|---|
| **Corporate provisioning via Autopilot / Intune** | Registration from a corporate network or approved MDM flow, device marked as `Managed` / `Compliant`. | False Positive (Benign) |
| **Corporate phone replacement / authorized BYOD** | Single iOS/Android enrollment during business hours from the employee's normal IP with valid MFA. | False Positive (Benign) |
| **Multiple devices registered by the same user** | Standard user enrolls 3+ Linux/Windows hosts within minutes from VPS or anonymous VPN IPs. | Critical True Positive (`T1098`) |
| **Registration right after anomalous sign-in or AitM phishing** | Unmanaged personal device added minutes after an impossible-travel or token-replay detection. | Critical True Positive |

---

## 2. KQL Tip: tracking device registrations in AuditLogs

When triaging the incident in Microsoft Sentinel, the query below projects additional columns from `AuditLogs` to display the initiating user, device name, `DeviceId`, source IP, and `CorrelationId`.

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

## 3. Investigation Roadmap: the 5 mandatory questions

### 1. What was done?
Verify in `AuditLogs` which type of device object was created:
- Was it `Add registered device` (BYOD/Workplace Join) or `Add device` (Entra Joined / Hybrid)?
- Which OS and `DeviceName` appear in `NewValue`?
- Record `DeviceId` and `CorrelationId` for cross-log correlation.

### 2. Who did it?
Inspect `InitiatorUPN` and `SourceIP`:
- Does the user hold privileged roles or access to finance/engineering systems?
- Does `SourceIP` belong to a cloud/VPS provider or an unexpected region?
- How many active devices does this user already have registered in Entra ID?

### 3. Should they have been able to do it?
Review tenant-level device governance settings:
- Under **Device settings**, can all users join devices to Microsoft Entra (`Users may join devices = All`), or is it restricted to IT?
- Is MFA enforced for device registration (`Require Multifactor Authentication to register or join devices`)?

### 4. Is there a formal ticket?
Cross-check `InitiatorUPN` and `DeviceName` against your **ITSM** platform (ServiceNow, Jira Service Management, Freshservice, or Zendesk):
- Is there a ticket for a laptop refresh, mobile replacement, or employee onboarding?
- Does the hostname or serial number match Intune or asset inventory?

### 5. Was the session legitimate?
Inspect the `SigninLogs` session immediately preceding the device registration:
- Did the prior sign-in originate from an already compliant device (`IsCompliant == true`) with phishing-resistant MFA, or from an unfamiliar non-compliant browser?

---

## 4. Where to investigate in the portal

To inspect the suspicious device and global policies in the Microsoft Entra admin center (`entra.microsoft.com`):

1. **Inspect device details:**
   - Navigate to: `Identity > Devices > All devices`.
   - Search by `DeviceName` or `DeviceId` to review `Join type`, `OS`, `MDM` (Intune vs. `None`), `Compliant`, and `Registered` timestamp.
2. **Review all devices linked to the user:**
   - Navigate to: `Identity > Users > All users > [User] > Devices`.
   - Look for duplicate devices or unusual operating systems for that user's role.
3. **Audit tenant Device Settings:**
   - Navigate to: `Identity > Devices > Device settings`.
   - Verify **Users may join devices**, **Maximum number of devices per user**, and **Require MFA to register or join devices**.

---

## 5. Response, Containment, and Post-Incident Audit

If the device registration is confirmed unauthorized:

1. **Disable and delete the device in Entra ID:**
   - Under `Identity > Devices > All devices > [Device]`, click **Disable** immediately (then **Delete** after preserving evidence). This invalidates any *Primary Refresh Token* (PRT) issued to that hardware.
2. **Contain the user account:**
   - Run **Revoke sessions** on the user account, reset the password, and audit registered MFA methods.
3. **Audit all sign-ins from the suspicious `DeviceId`:**
   - Run the query below against `SigninLogs` using the `DeviceId` from `AuditLogs` to identify every application accessed by the rogue device.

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

## 6. Control Mapping and Compliance

| Framework / Standard | Related Control | Practical Implementation |
|---|---|---|
| **MITRE ATT&CK** | `T1098` (Account Manipulation), `T1550` (Use Alternate Auth Material) | Detecting unauthorized device enrollment for PRT persistence. |
| **NIST CSF 2.0** | `PR.AA-03` (Access Control), `DE.CM-03` (Identity Monitoring) | Restricting device join and alerting continuously on `AuditLogs`. |
| **CIS Controls v8** | `1.1` (Asset Inventory) / `6.5` (MFA on Enrollment) | Blocking unmanaged devices and requiring MFA during registration. |
| **ISO/IEC 27001:2022** | `A.8.1` (User Endpoint Devices), `A.8.5` (Secure Authentication) | Ensuring only approved endpoints can access corporate applications. |
| **LGPD / GDPR** | LGPD Art. 46 / GDPR Art. 32 | Preventing persistent access from unauthorized personal/external hardware. |
