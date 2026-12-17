---
title: "Domain and Federation Changes in Microsoft Security: Investigating with Entra ID and Sentinel"
description: "Microsoft Security playbook for SOC analysts to investigate SAML federation and domain changes in Entra ID using Microsoft Sentinel and KQL."
date: 2026-12-17
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, saml, iam, kql, soc, dfir]
nivel: Avançado
draft: false
---

> **TL;DR:** Modifying domain federation settings in Microsoft Entra ID (such as changing `IssuerUri`, `PassiveLogOnUri`, or the SAML token-signing certificate) lets an attacker forge identity assertions for any user in that domain, bypassing MFA. This playbook walks through investigating these events in **Microsoft Security** using Microsoft Sentinel, KQL (`AuditLogs` and `SigninLogs`), ITSM correlation, and containment.

---

## 1. What does this incident mean?

Within the **Microsoft Security** ecosystem, Microsoft Sentinel monitors `AuditLogs` for `DirectoryManagement` operations targeting domains and federation trust, including `Set domain authentication`, `Set federation settings on domain`, `Add domain to company`, and `Verify domain`.

As documented in the [Microsoft Sentinel built-in threat detection catalog on Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) and the official [Microsoft Entra ID SAML federation documentation](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-saml-idp), an attacker who gains `Global Administrator` or `Domain Name Administrator` rights can redirect domain trust to an attacker-controlled identity provider (`MITRE ATT&CK T1484.002`), establishing stealthy tenant-wide persistence.

### Benign vs. malicious scenarios

| Scenario | Common Indicators | Classification |
|---|---|---|
| **Scheduled AD FS / IdP certificate renewal** | `Set federation settings on domain` during a maintenance window by a known IAM/automation account with an approved ticket. | False Positive (Benign) |
| **Planned migration from Federated to Managed** | Switch from `Federated` to `Managed` backed by a formal change ticket decommissioning legacy AD FS. | False Positive (Benign) |
| **New domain or `IssuerUri` change without a ticket** | New `PassiveLogOnUri` pointing to unknown external infrastructure or a VPS outside corporate domains. | Critical True Positive (`T1484.002`) |
| **Change made by a Service Principal or compromised account** | Off-hours action from an anomalous IP right after an impossible-travel or suspicious OAuth consent alert. | Critical True Positive |

---

## 2. KQL Tip: tracking domain and federation changes in AuditLogs

When triaging the incident in Microsoft Sentinel, the query below projects additional columns from `AuditLogs` to display the domain/federation operation, who initiated it, and the old and new property values.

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

## 3. Investigation Roadmap: the 5 mandatory questions

### 1. What was done?
Inspect `OldValue` and `NewValue` in `AuditLogs`:
- Was `AuthenticationType` switched (`Managed` to `Federated`), or were `TokenSigningCertificate`, `PassiveLogOnUri`, or `IssuerUri` modified?
- Was a new custom domain added to the tenant?
- Record `CorrelationId` and the affected domain (`DomainTarget`).

### 2. Who did it?
Verify `InitiatorUPN`, `InitiatorApp`, and `SourceIP`:
- Was the change made by an authorized IAM engineer or a known sync Service Principal (such as Microsoft Entra Connect)?
- Check recent sign-ins for the initiator in `SigninLogs` (or `AADServicePrincipalSignInLogs`) to confirm a corporate IP and valid MFA.

### 3. Should they have been able to do it?
Confirm the roles assigned to the initiating account:
- Only `Global Administrator` and `Domain Name Administrator` can modify domain and federation settings in Entra ID.
- Was elevation performed via approved PIM activation, or did the account hold a permanent assignment?

### 4. Is there a formal ticket?
Federation changes impact organization-wide authentication and require strict tracking in **ITSM** (ServiceNow, Jira Service Management, Freshservice, or Zendesk):
- Is there an approved change ticket for SAML certificate rotation, IdP migration, or onboarding a subsidiary domain?
- Confirm that `NewValue` matches the exact endpoint and certificate documented in the ticket.

### 5. Was the session legitimate?
Validate the originating administrator or application session:
- Did the admin sign-in come from a compliant device (`IsCompliant == true`) using phishing-resistant MFA (*Passkey* / FIDO2)?
- Without a change ticket and with a federation URL pointing to an unfamiliar host, treat it immediately as a maximum-severity incident.

---

## 4. Where to investigate in the portal

To review domains, identity providers, and history directly in the Microsoft Entra admin center (`entra.microsoft.com`):

1. **Check custom domains and authentication type:**
   - Navigate to: `Identity > Settings > Domain names`.
   - Review the `Authentication` column (`Managed` vs `Federated`) across all domains and look for unfamiliar domains.
2. **Inspect external identity providers and SAML/WS-Fed config:**
   - Navigate to: `Identity > External Identities > All identity providers`.
   - Verify registered `PassiveLogOnUri`, `IssuerUri`, and signing certificates.
3. **Audit full directory logs:**
   - Navigate to: `Identity > Monitoring & health > Audit logs` filtered by `Category = DirectoryManagement`.

---

## 5. Response, Containment, and Post-Incident Audit

If the federation or domain change is confirmed unauthorized:

1. **Revert the federation or domain configuration immediately:**
   - Restore legitimate corporate IdP settings or temporarily switch the affected domain back to `Managed` (via Microsoft Graph / PowerShell using a clean break-glass account) to invalidate the rogue IdP.
2. **Contain the initiating identity and audit the tenant:**
   - Run **Revoke sessions** on the initiating account, reset credentials, inspect suspicious *Client Secrets* on *Service Principals*, and audit `Global Administrator` assignments.
3. **Audit recent sign-ins on the affected domain:**
   - Run the query below against `SigninLogs` to identify federated or single-factor authentications over the last 48 hours and spot potentially forged sessions.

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

## 6. Control Mapping and Compliance

| Framework / Standard | Related Control | Practical Implementation |
|---|---|---|
| **MITRE ATT&CK** | `T1484.002` (Domain Trust Modification) | Detecting SAML federation hijacking and domain-level backdoors. |
| **NIST CSF 2.0** | `PR.AA-05` (Least Privilege), `DE.CM-03` (Identity Monitoring) | Restricting domain admin roles with immediate Sentinel alerting. |
| **CIS Controls v8** | `5.4` / `6.8` (Admin Accounts & RBAC) | Enforcing PIM + approval for `Domain Name Administrator`. |
| **ISO/IEC 27001:2022** | `A.8.5` (Secure Authentication), `A.8.32` (Change Management) | Strict change control over federated identity provider settings. |
| **LGPD / GDPR** | LGPD Art. 46 / GDPR Art. 32 | Protecting the authentication trust chain from unauthorized tampering. |
