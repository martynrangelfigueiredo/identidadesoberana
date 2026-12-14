---
title: "Notfallkonten in Microsoft Security: Untersuchungsleitfaden mit Entra ID und Sentinel"
description: "Operatives Microsoft Security Playbook für SOC-Analysten zur Untersuchung von Anmeldungen und Änderungen an Notfallkonten (Break-Glass) in Entra ID mit Sentinel und KQL."
date: 2026-12-03
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, pam, iam, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR:** Notfallkonten (*Break-Glass Accounts*) in Microsoft Entra ID besitzen die Rolle `Global Administrator` und sind häufig von Conditional-Access-Richtlinien ausgenommen, um eine vollständige Aussperrung aus dem Tenant zu verhindern. Jede Anmeldung oder Änderung erfordert eine sofortige Triage. Dieses Playbook zeigt die Untersuchung in **Microsoft Security** mit Microsoft Sentinel, KQL (`SigninLogs` und `AuditLogs`), ITSM-Abgleich und Eindämmung.

---

## 1. Was bedeutet dieser Vorfall?

Im **Microsoft Security**-Ökosystem überwacht Microsoft Sentinel `SigninLogs` und `AuditLogs` auf jede Aktivität von definierten Notfallkonten (dedizierte `*.onmicrosoft.com`-Konten für Ausfälle von Föderation oder MFA).

Wie im [Erkennungskatalog von Microsoft Sentinel auf Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) und der [Dokumentation für Notfallzugriffskonten in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access) beschrieben, besitzen diese Konten permanente Höchstrechte. Jede ungeplante Nutzung birgt das Risiko einer vollständigen Tenant-Übernahme (`MITRE ATT&CK T1078.004` / `T1098`).

### Gutartige vs. bösartige Szenarien

| Szenario | Typische Indikatoren | Klassifizierung |
|---|---|---|
| **Geplanter Business-Continuity-/DR-Test** | Genehmigtes Wartungsfenster, Change-Ticket durch IAM, bekannte Unternehmens-/PAM-IP, sofortiges Beenden der Sitzung nach dem Test. | False Positive (Gutartig) |
| **Echter Notfalleinsatz bei IdP-/MFA-Ausfall** | Laufender Sev1/P1-Incident, koordinierte Nutzung durch IT-/Security-Leitung zur Wiederherstellung des Zugriffs. | False Positive (Legitimer Kriseneinsatz) |
| **Externe Anmeldeversuche oder *Password Spraying*** | Viele Fehlversuche (`ResultType` 50126 oder 50053) von externen IPs, VPS oder unbekannten Netzen gegen das Notfallkonto. | True Positive (Angriffsversuch) |
| **Erfolgreiche Anmeldung ohne Ticket oder außerhalb des Fensters** | `ResultType == "0"` gefolgt von Änderungen in `AuditLogs` (neue Benutzer, Conditional-Access-Änderungen oder MFA-Registrierung). | Kritisches True Positive (`T1078.004`) |

---

## 2. KQL-Tipp: Anmeldungen von Notfallkonten in SigninLogs prüfen

Bei der Übernahme des Incidents in Microsoft Sentinel projiziert die folgende Abfrage zusätzliche Spalten aus `SigninLogs`, um Anmeldestatus, Ergebniscode (`ResultType`), Quell-IP, Standort und `CorrelationId` überwachter Notfallkonten sichtbar zu machen.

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

## 3. Untersuchungsleitfaden: die 5 Pflichtfragen

### 1. Was wurde getan?
Prüfen Sie in `SigninLogs`, ob nur ein blockierter/fehlgeschlagener Versuch oder eine erfolgreiche Anmeldung (`ResultType == "0"`) vorlag:
- Bei `ResultType == "0"` prüfen Sie sofort `AuditLogs` auf Benutzeranlage, Rollenzuweisungen oder Richtlinienänderungen nach dem Login.
- Notieren Sie `CorrelationId` und `UniqueTokenIdentifier`.

### 2. Wer hat es getan?
Da Notfallkonten streng in Tresoren oder PAM-Systemen verwahrt werden:
- Analysieren Sie `IPAddress`, `LocationDetails` und `UserAgent`.
- Prüfen Sie im Passwort-Tresor / PAM-System, wer das Secret oder den FIDO2-*Passkey* des Kontos abgerufen hat.

### 3. Hätte die Person das tun dürfen?
Prüfen Sie die Absicherung des Notfallkontos:
- Nutzt das Konto starke Authentifizierung (z. B. FIDO2-*Passkey* oder im Tresor rotierte komplexe Zugangsdaten)?
- Ist das Konto als reines Cloud-Konto (`*.onmicrosoft.com`) ohne Abhängigkeit von einem externen IdP angelegt?

### 4. Gibt es ein formelles Change-Ticket?
Gleiche den genauen Zeitstempel mit dem **ITSM**-System (ServiceNow, Jira Service Management, Freshservice oder Zendesk) ab:
- Liegt ein genehmigtes Change-Ticket für einen regelmäßigen Notfalltest vor?
- Oder existiert ein aktiver kritischer Vorfall (P1/Sev1), der die Nutzung rechtfertigt?

### 5. War die Sitzung legitim?
Verifizieren Sie die Sitzung direkt mit dem IAM-Team und den Konto-Verantwortlichen:
- Stammte die Quell-IP von einer gehärteten Admin-Workstation (*PAW*) oder einem autorisierten PAM-Jump-Host?
- Falls niemand die Nutzung bestätigt, behandeln Sie den Vorfall sofort als kritische Tenant-Kompromittierung.

---

## 4. Wo im Portal untersuchen?

Zur Überprüfung von Verlauf und Rollen im Microsoft Entra admin center (`entra.microsoft.com`):

1. **Anmeldeverlauf des Notfallkontos prüfen:**
   - Pfad: `Identity > Users > All users > [Notfallkonto] > Sign-in logs`.
   - Prüfen Sie interaktive und nicht-interaktive Anmeldungen sowie `Authentication Details`.
2. **Durch das Konto ausgeführte Änderungen auditieren:**
   - Pfad: `Identity > Monitoring & health > Audit logs`.
   - Nach `Initiated by` mit dem UPN des Notfallkontos filtern.
3. **Authentifizierungsmethoden und aktive Rollen prüfen:**
   - Unter `Authentication methods` und `Assigned roles` sicherstellen, dass keine unbekannten Methoden hinzugefügt wurden.

---

## 5. Reaktion, Eindämmung und Post-Incident-Audit

Bei bestätigter unbefugter Nutzung oder Änderung eines Notfallkontos:

1. **Sitzungen widerrufen und Zugangsdaten sofort rotieren:**
   - Im Microsoft Entra admin center (`Users > [Notfallkonto]`) sofort **Revoke sessions** ausführen, bei Bedarf Anmeldung vorübergehend sperren (sofern ein zweites sicheres Notfallkonto existiert) und Passwort sowie FIDO2-Schlüssel im PAM-Tresor rotieren.
2. **Alle administrativen Aktionen nach dem Login prüfen:**
   - Führen Sie die folgende Abfrage auf `AuditLogs` aus, um alle Operationen durch oder gegen das Konto in den letzten 48 Stunden aufzulisten.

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

3. **Auf Persistenz im Tenant prüfen:**
   - Kontrollieren Sie neue *App Registrations*, hinzugefügte *Client Secrets* bei *Service Principals*, neue `#EXT#`-Gastkonten und Änderungen an Conditional Access im Vorfallszeitraum.

---

## 6. Kontroll-Mapping und Compliance

| Framework / Standard | Zugehörige Kontrolle | Praktische Umsetzung |
|---|---|---|
| **MITRE ATT&CK** | `T1078.004` (Cloud Accounts), `T1098` (Account Manipulation) | Echtzeit-Überwachung hochprivilegierter Notfallkonten. |
| **NIST CSF 2.0** | `PR.AA-05` (Least Privilege), `DE.CM-03` (Identitätsüberwachung) | Kontrollierte Verwahrung von Notfallkonten und Sentinel-Alerting. |
| **CIS Controls v8** | `5.4` / `6.8` (Trennung von Admin-Konten) | Strikte Trennung zwischen Tageskonten und auditierten Notfallkonten. |
| **ISO/IEC 27001:2022** | `A.8.2` (Privilegierte Zugriffsrechte) | Nachvollziehbare Dokumentation jeder Notfallnutzung in ITSM und SIEM. |
| **DSGVO / LGPD** | Art. 32 DSGVO / Art. 46 LGPD | Schutz der höchsten Administrationsebene vor unbefugtem Zugriff. |

