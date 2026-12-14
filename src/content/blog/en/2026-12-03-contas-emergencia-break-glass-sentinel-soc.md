---
title: "Emergency Access Accounts in Microsoft Security: Investigation Guide with Entra ID and Sentinel"
description: "Microsoft Security playbook for SOC analysts to investigate sign-ins or changes to emergency access (break-glass) accounts in Entra ID using Microsoft Sentinel and KQL."
date: 2026-12-03
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, pam, iam, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR:** Emergency access (*break-glass*) accounts in Microsoft Entra ID hold the `Global Administrator` role and are often excluded from Conditional Access policies to prevent total tenant lockout. Any sign-in or modification on these accounts demands immediate triage. This playbook walks through investigating these events in **Microsoft Security** using Microsoft Sentinel, KQL (`SigninLogs` and `AuditLogs`), ITSM correlation, and containment.

---

## 1. What does this incident mean?

Within the **Microsoft Security** ecosystem, Microsoft Sentinel monitors `SigninLogs` and `AuditLogs` for any activity involving designated emergency access accounts (dedicated `*.onmicrosoft.com` cloud-only accounts reserved for federation or MFA outage recovery).

As documented in the [Microsoft Sentinel built-in threat detection catalog on Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) and the official [Microsoft Entra ID emergency access accounts guide](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access), because these accounts carry permanent maximum privilege and policy exclusions, any unplanned use poses a critical risk of full tenant takeover (`MITRE ATT&CK T1078.004` / `T1098`).

### Benign vs. malicious scenarios

| Scenario | Common Indicators | Classification |
|---|---|---|
| **Scheduled disaster recovery (DR) test** | Approved change window, IAM team ticket, known corporate/PAM bastion IP, session terminated promptly after testing. | False Positive (Benign) |
| **Active outage recovery (IdP/MFA down)** | Active Sev1/P1 incident ticket, coordinated use by IT/Security leadership to restore administrative access. | False Positive (Legitimate crisis use) |
| **External sign-in attempts or password spray** | Multiple failures (`ResultType` 50126 or 50053) from external VPS IPs or unknown networks targeting the break-glass UPN. | True Positive (Attack attempt) |
| **Successful sign-in without ticket or outside window** | `ResultType == "0"` followed by `AuditLogs` changes (user creation, Conditional Access edits, or MFA registration). | Critical True Positive (`T1078.004`) |

---

## 2. KQL Tip: monitoring emergency access account sign-ins in SigninLogs

When triaging the incident in Microsoft Sentinel, the query below projects additional columns from `SigninLogs` to surface sign-in status, result code (`ResultType`), source IP, geolocation, and `CorrelationId` for monitored emergency accounts.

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

## 3. Investigation Roadmap: the 5 mandatory questions

### 1. What was done?
Check `SigninLogs` to see if the event was a failed/blocked attempt or a successful sign-in (`ResultType == "0"`):
- If `ResultType == "0"`, immediately inspect `AuditLogs` for user creation, privileged role assignments, or policy changes following the sign-in.
- Record `CorrelationId` and `UniqueTokenIdentifier`.

### 2. Who did it?
Since emergency accounts are strictly stored in a physical vault or PAM system:
- Inspect `IPAddress`, `LocationDetails`, and `UserAgent`.
- Check your password vault / PAM audit log to see who checked out the credentials or FIDO2 *Passkey* for that account.

### 3. Should they have been able to do it?
Verify the emergency account's protection baseline:
- Does the account enforce strong authentication (such as a FIDO2 *Passkey* or vault-rotated complex secret) rather than a weak password?
- Is it configured as a cloud-only account (`*.onmicrosoft.com`) independent of external federation?

### 4. Is there a formal ticket?
Cross-check the exact timestamp against your **ITSM** platform (ServiceNow, Jira Service Management, Freshservice, or Zendesk):
- Is there an approved change ticket for periodic DR testing?
- Or is there an active critical incident (Sev1/P1) justifying emergency activation?

### 5. Was the session legitimate?
Confirm end-to-end legitimacy with IAM and account custodians:
- Did the source IP originate from a hardened Privileged Access Workstation (*PAW*) or authorized PAM jump host?
- If no custodian recognizes the activity, treat it immediately as a critical tenant compromise.

---

## 4. Where to investigate in the portal

To inspect account history and assignments directly in the Microsoft Entra admin center (`entra.microsoft.com`):

1. **Review emergency account sign-in history:**
   - Navigate to: `Identity > Users > All users > [Emergency Account] > Sign-in logs`.
   - Check interactive and non-interactive sign-ins plus `Authentication Details`.
2. **Audit changes performed by the account:**
   - Navigate to: `Identity > Monitoring & health > Audit logs`.
   - Filter `Initiated by` using the emergency account's UPN.
3. **Verify authentication methods and active roles:**
   - Check `Authentication methods` and `Assigned roles` on the user blade to ensure no unknown methods were added.

---

## 5. Response, Containment, and Post-Incident Audit

If unauthorized use or modification of an emergency account is confirmed:

1. **Revoke sessions and rotate credentials immediately:**
   - In the Microsoft Entra admin center (`Users > [Emergency Account]`), run **Revoke sessions**, temporarily block sign-in if a second healthy emergency account is available, and rotate both the password and FIDO2 keys in the PAM vault.
2. **Audit all post-sign-in administrative actions:**
   - Run the query below against `AuditLogs` to list every operation initiated by or targeting the emergency account over the last 48 hours.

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

3. **Hunt for tenant-wide persistence:**
   - Review new *App Registrations*, *Client Secrets* added to *Service Principals*, newly invited `#EXT#` guest users, and Conditional Access changes during the incident window.

---

## 6. Control Mapping and Compliance

| Framework / Standard | Related Control | Practical Implementation |
|---|---|---|
| **MITRE ATT&CK** | `T1078.004` (Cloud Accounts), `T1098` (Account Manipulation) | Real-time monitoring and alerting for maximum-privilege emergency accounts. |
| **NIST CSF 2.0** | `PR.AA-05` (Least Privilege), `DE.CM-03` (Identity Monitoring) | Controlled custody of break-glass credentials with immediate Sentinel detection. |
| **CIS Controls v8** | `5.4` / `6.8` (Dedicated Admin Accounts) | Strict separation between daily accounts and audited emergency access accounts. |
| **ISO/IEC 27001:2022** | `A.8.2` (Privileged Access Rights) | Full ITSM and SIEM traceability for every emergency account activation. |
| **LGPD / GDPR** | LGPD Art. 46 / GDPR Art. 32 | Protecting the highest administrative control plane against unauthorized access. |

