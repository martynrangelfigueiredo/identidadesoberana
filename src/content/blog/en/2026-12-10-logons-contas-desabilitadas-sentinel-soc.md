---
title: "Sign-in Attempts to Disabled Accounts in Microsoft Security: Triage with Entra ID and Sentinel"
description: "Microsoft Security playbook for SOC analysts to investigate IPs attempting sign-ins against disabled accounts in Entra ID using Microsoft Sentinel and KQL."
date: 2026-12-10
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, threat-hunting, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR:** Disabled former-employee accounts in Microsoft Entra ID act as high-fidelity passive sensors. When a single IP accumulates multiple `50057` (*User account is disabled*) errors across accounts, it strongly signals credential stuffing or password spraying with stale breach lists. This playbook covers investigating these events in **Microsoft Security** using Microsoft Sentinel, KQL (`SigninLogs`), ITSM correlation, and containment.

---

## 1. What does this incident mean?

Within the **Microsoft Security** ecosystem, Microsoft Sentinel monitors `SigninLogs` for IP addresses generating repeated `ResultType == "50057"` (user account disabled in directory) failures within a short window.

As documented in the [Microsoft Sentinel built-in threat detection catalog on Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) and the official [Microsoft Entra ID authentication error code reference](https://learn.microsoft.com/en-us/entra/identity/platform/reference-error-codes), legitimate users rarely attempt sign-ins across multiple deactivated accounts simultaneously. This pattern points to automated scanning with leaked credentials (`MITRE ATT&CK T1110.004` Credential Stuffing / `T1110.003` Password Spraying).

### Benign vs. malicious scenarios

| Scenario | Common Indicators | Classification |
|---|---|---|
| **Stale device or script from a former employee** | Single disabled account repeatedly triggering `50057` from a known corporate/VPN IP or cached workstation. | False Positive (Benign — clear cached credentials) |
| **Third-party service syncing an offboarded account** | Approved SaaS integration polling a recently disabled account from a known vendor IP. | False Positive (Benign — update JML offboarding) |
| **External IP scanning multiple disabled UPNs** | Same `IPAddress` (VPS, commercial VPN, or proxy) hitting 3+ distinct accounts with `ResultType == "50057"`. | True Positive (`T1110.003` / `T1110.004`) |
| **IP hitting disabled accounts and succeeding on an active one** | Same `IPAddress` logs `50057` on ex-employees alongside `0` or `50076` (MFA prompt) on an active employee. | Critical True Positive (Valid password exposed) |

---

## 2. KQL Tip: correlating IPs targeting disabled accounts in SigninLogs

When triaging the incident in Microsoft Sentinel, the query below summarizes `SigninLogs` by `IPAddress` to surface how many distinct disabled accounts were targeted, the applications hit, and source locations.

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

## 3. Investigation Roadmap: the 5 mandatory questions

### 1. What was done?
Check whether the `IPAddress` only triggered `50057` or also targeted active accounts with different outcomes:
- Did the same IP achieve `ResultType == "0"` (success) or `50076` (MFA required — meaning the password matched!)?
- Which `ClientAppUsed` and `UserAgent` appeared (modern browser, `python-requests`, or legacy protocols)?

### 2. Who did it?
Assess the origin infrastructure of `IPAddress`:
- Does the IP belong to a cloud/VPS provider, anonymous VPN exit, or unusual residential range?
- Do `UserAgent` and request cadence indicate automated batch tooling?

### 3. Should they have been able to do it?
Confirm account hygiene and tenant-level protections:
- Do all offboarded employee accounts have `AccountEnabled == false` and active sessions revoked?
- Are *Microsoft Entra Password Protection* and *Smart Lockout* enabled?

### 4. Is there a formal ticket?
For single-account incidents, cross-check your **ITSM** platform (ServiceNow, Jira Service Management, Freshservice, or Zendesk):
- Is there a recent offboarding ticket with an unreturned laptop or cached service account?
- When a single external IP hits multiple disabled UPNs, there is no legitimate business justification.

### 5. Was the session legitimate?
Verify whether any active account touched by the same IP established a session:
- If the IP achieved `ResultType == "0"` on any active user, that account's password and potentially its token are compromised.

---

## 4. Where to investigate in the portal

To inspect sign-ins and account status directly in the Microsoft Entra admin center (`entra.microsoft.com`):

1. **Filter sign-in logs by error code:**
   - Navigate to: `Identity > Monitoring & health > Sign-in logs`.
   - Filter by `Sign-in error code` = `50057` to locate the suspicious IP, then clear the error filter and filter solely by `IP address` to see every attempt (including successes).
2. **Verify disabled account status:**
   - Navigate to: `Identity > Users > All users` and confirm `Account enabled` is set to `No`.
3. **Check brute-force and risk detections:**
   - Navigate to: `Protection > Identity Protection > Risky users` and `Risk detections`.

---

## 5. Response, Containment, and Post-Incident Audit

If the same IP touched active accounts or succeeded on any authentication:

1. **Check all outcomes from that IP across active accounts:**
   - Run the query below against `SigninLogs` for the suspicious IP to list every result (`0`, `50076`, `50126`, `50057`) over the last 48 hours.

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

2. **Contain active accounts with matched passwords (`0` or `50076`):**
   - Run **Revoke sessions** immediately in Entra ID, enforce a password reset, and audit registered MFA methods.
3. **Block the offending IP:**
   - If confirmed as pure attack infrastructure (VPS/anonymous proxy), add the `IPAddress` to a blocked *Named Location* in Conditional Access.

---

## 6. Control Mapping and Compliance

| Framework / Standard | Related Control | Practical Implementation |
|---|---|---|
| **MITRE ATT&CK** | `T1110.003` (Password Spraying), `T1110.004` (Credential Stuffing) | Leveraging disabled accounts as early-warning scan sensors. |
| **NIST CSF 2.0** | `DE.CM-03` (Identity Monitoring), `RS.AN-03` (Incident Analysis) | Correlating `50057` alerts with successful sign-ins from the same IP. |
| **CIS Controls v8** | `5.3` (Disable Dormant Accounts) / `8.5` (Detailed Audit Logs) | Strict JML offboarding and `SigninLogs` retention. |
| **ISO/IEC 27001:2022** | `A.5.18` (Access Rights), `A.8.16` (Monitoring Activities) | Auditing access attempts targeting inactive identities. |
| **LGPD / GDPR** | LGPD Art. 46 / GDPR Art. 32 | Preventing account takeover from leaked credential reuse. |

