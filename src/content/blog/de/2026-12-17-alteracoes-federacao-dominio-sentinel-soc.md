---
title: "Domain- und Verbundänderungen in Microsoft Security: Untersuchung mit Entra ID und Sentinel"
description: "Operatives Microsoft Security Playbook für SOC-Analysten zur Untersuchung von SAML-Federation- und Domain-Änderungen in Entra ID mit Sentinel und KQL."
date: 2026-12-17
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, saml, iam, kql, soc, dfir]
nivel: Avançado
draft: false
---

> **TL;DR:** Änderungen an der Domain-Federation in Microsoft Entra ID (z. B. `IssuerUri`, `PassiveLogOnUri` oder SAML-Signaturzertifikat) ermöglichen es Angreifern, Identitäts-Assertions für beliebige Domain-Benutzer zu fälschen und MFA zu umgehen. Dieses Playbook zeigt die Untersuchung in **Microsoft Security** mit Microsoft Sentinel, KQL (`AuditLogs` und `SigninLogs`), ITSM-Abgleich und Eindämmung.

---

## 1. Was bedeutet dieser Vorfall?

Im **Microsoft Security**-Ökosystem überwacht Microsoft Sentinel `AuditLogs` auf Operationen der Kategorie `DirectoryManagement` rund um Domains und Verbundvertrauen, darunter `Set domain authentication`, `Set federation settings on domain`, `Add domain to company` oder `Verify domain`.

Wie im [Erkennungskatalog von Microsoft Sentinel auf Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) und der [Dokumentation zur SAML-Federation in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-saml-idp) beschrieben, kann ein Angreifer mit `Global Administrator`- oder `Domain Name Administrator`-Rechten das Vertrauen auf einen eigenen Identity Provider umlenken (`MITRE ATT&CK T1484.002`) und dauerhafte Persistenz im gesamten Tenant erlangen.

### Gutartige vs. bösartige Szenarien

| Szenario | Typische Indikatoren | Klassifizierung |
|---|---|---|
| **Geplante AD-FS-/IdP-Zertifikatserneuerung** | Ereignis `Set federation settings on domain` im Wartungsfenster durch bekanntes IAM-/Automatisierungskonto mit Change-Ticket. | False Positive (Gutartig) |
| **Geplante Migration von Federated auf Managed** | Wechsel von `Federated` zu `Managed` mit genehmigtem Change-Ticket zur Ablösung von Legacy-AD-FS. | False Positive (Gutartig) |
| **Neue Domain oder geänderte `IssuerUri` ohne Ticket** | Neue `PassiveLogOnUri` verweist auf unbekannte externe Infrastruktur oder VPS außerhalb der Unternehmensdomain. | Kritisches True Positive (`T1484.002`) |
| **Änderung durch *Service Principal* oder kompromittiertes Konto** | Aktion außerhalb der Geschäftszeiten von untypischer IP direkt nach Unmögliche-Reise- oder OAuth-Warnung. | Kritisches True Positive |

---

## 2. KQL-Tipp: Domain- und Verbundänderungen in AuditLogs prüfen

Bei der Übernahme des Incidents in Microsoft Sentinel projiziert die folgende Abfrage zusätzliche Spalten aus `AuditLogs`, um die ausgeführte Operation, den Initiator sowie alte und neue Werte der geänderten Eigenschaften sichtbar zu machen.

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

## 3. Untersuchungsleitfaden: die 5 Pflichtfragen

### 1. Was wurde getan?
Prüfen Sie `OldValue` und `NewValue` in `AuditLogs`:
- Wurde `AuthenticationType` (`Managed` zu `Federated`), `TokenSigningCertificate`, `PassiveLogOnUri` oder `IssuerUri` geändert?
- Wurde eine neue benutzerdefinierte Domain zum Tenant hinzugefügt?
- Notieren Sie `CorrelationId` und den betroffenen Domainnamen (`DomainTarget`).

### 2. Wer hat es getan?
Prüfen Sie `InitiatorUPN`, `InitiatorApp` und `SourceIP`:
- Wurde die Änderung durch einen autorisierten IAM-Engineer oder einen bekannten *Service Principal* (z. B. Microsoft Entra Connect) ausgelöst?
- Prüfen Sie die jüngsten Anmeldungen des Initiators in `SigninLogs` (bzw. `AADServicePrincipalSignInLogs`), um bekannte IP und gültiges MFA zu bestätigen.

### 3. Hätte die Person das tun dürfen?
Prüfen Sie die zugewiesenen Rollen des Initiators:
- Nur `Global Administrator` und `Domain Name Administrator` dürfen Domain- und Verbundparameter in Entra ID ändern.
- Erfolgte eine zeitlich begrenzte PIM-Aktivierung mit Genehmigung oder bestand eine permanente Rolle?

### 4. Gibt es ein formelles Change-Ticket?
Verbundänderungen betreffen Anmeldungen des gesamten Unternehmens und erfordern zwingend ein **ITSM**-Ticket (ServiceNow, Jira Service Management, Freshservice oder Zendesk):
- Existiert ein genehmigtes Change-Ticket für Zertifikatstausch, IdP-Migration oder neue Tochter-Domain?
- Entspricht `NewValue` exakt den im Ticket dokumentierten Endpunkten und Zertifikaten?

### 5. War die Sitzung legitim?
Validieren Sie die Sitzung des Administrators oder der App:
- Stammte die Admin-Anmeldung von einem konformen Gerät (`IsCompliant == true`) mit phishing-resistentem MFA (*Passkey* / FIDO2)?
- Fehlt ein Ticket und verweist die Verbund-URL auf eine fremde Domain, ist sofort höchste Priorität auszurufen.

---

## 4. Wo im Portal untersuchen?

Zur direkten Kontrolle im Microsoft Entra admin center (`entra.microsoft.com`):

1. **Benutzerdefinierte Domains und Authentifizierungstyp prüfen:**
   - Pfad: `Identity > Settings > Domain names`.
   - Kontrollieren Sie die Spalte `Authentication` (`Managed` vs. `Federated`) und suchen Sie nach unbekannten Domains.
2. **Externe Identitätsanbieter und SAML-/WS-Fed-Konfiguration prüfen:**
   - Pfad: `Identity > External Identities > All identity providers`.
   - Verifizieren Sie `PassiveLogOnUri`, `IssuerUri` und hinterlegte Zertifikate.
3. **Vollständige Verzeichnis-Auditlogs prüfen:**
   - Pfad: `Identity > Monitoring & health > Audit logs` mit Filter `Category = DirectoryManagement`.

---

## 5. Reaktion, Eindämmung und Post-Incident-Audit

Bei bestätigter unbefugter Verbund- oder Domain-Änderung:

1. **Verbund- oder Domain-Konfiguration sofort zurücksetzen:**
   - Stellen Sie legitime IdP-Parameter wieder her oder schalten Sie die betroffene Domain (über ein sauberes Notfallkonto per Microsoft Graph / PowerShell) vorübergehend auf `Managed` um.
2. **Initiatorkonto eindämmen und gesamten Tenant prüfen:**
   - Führen Sie **Revoke sessions** beim Initiator aus, setzen Sie Zugangsdaten zurück, prüfen Sie verdächtige *Client Secrets* bei *Service Principals* und auditieren Sie `Global Administrator`-Zuweisungen.
3. **Kürzliche Anmeldungen auf der betroffenen Domain prüfen:**
   - Führen Sie die folgende Abfrage auf `SigninLogs` aus, um gefälschte oder föderierte Sitzungen der letzten 48 Stunden aufzudecken.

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

## 6. Kontroll-Mapping und Compliance

| Framework / Standard | Zugehörige Kontrolle | Praktische Umsetzung |
|---|---|---|
| **MITRE ATT&CK** | `T1484.002` (Domain Trust Modification) | Erkennung von SAML-Federation-Hijacking und Domain-Backdoors. |
| **NIST CSF 2.0** | `PR.AA-05` (Least Privilege), `DE.CM-03` (Identitätsüberwachung) | Beschränkung von Domain-Rollen und sofortiges Sentinel-Alerting. |
| **CIS Controls v8** | `5.4` / `6.8` (Admin-Konten & RBAC) | PIM + Genehmigungspflicht für `Domain Name Administrator`. |
| **ISO/IEC 27001:2022** | `A.8.5` (Sichere Authentifizierung), `A.8.32` (Change Management) | Strenge Änderungskontrolle für föderierte Identitätsanbieter. |
| **DSGVO / LGPD** | Art. 32 DSGVO / Art. 46 LGPD | Schutz der Vertrauenskette bei der Authentifizierung vor Missbrauch. |
