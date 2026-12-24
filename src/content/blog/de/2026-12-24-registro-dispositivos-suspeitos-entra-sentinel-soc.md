---
title: "Geräteregistrierungen in Microsoft Security: Untersuchung mit Entra ID und Sentinel"
description: "Operatives Microsoft Security Playbook für SOC-Analysten zur Untersuchung verdächtiger Geräteregistrierungen und PRT-Ausstellung in Entra ID mit Sentinel und KQL."
date: 2026-12-24
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, device-management, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR:** Gelingt es einem Angreifer, ein eigenes Gerät in Microsoft Entra ID zu registrieren (BYOD oder *Entra Joined*), kann er ein persistentes *Primary Refresh Token* (PRT) erhalten und gerätebasierte Kontrollen umgehen. Dieses Playbook zeigt die Untersuchung in **Microsoft Security** mit Microsoft Sentinel, KQL (`AuditLogs` und `SigninLogs`), ITSM-Abgleich und Eindämmung.

---

## 1. Was bedeutet dieser Vorfall?

Im **Microsoft Security**-Ökosystem überwacht Microsoft Sentinel die Tabelle `AuditLogs` auf Ereignisse der Kategorien `Device` und `DirectoryManagement` wie `Add registered device`, `Add device` oder `Update device`, sobald neue Endgeräte im Verzeichnis registriert werden.

Wie im [Erkennungskatalog von Microsoft Sentinel auf Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) und der [Dokumentation zur Geräteverwaltung in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/devices/manage-stale-devices) beschrieben, können Angreifer bei uneingeschränkter Geräteregistrierung ohne Intune-Compliance-Pflicht eigene virtuelle Maschinen registrieren (`MITRE ATT&CK T1098` / `T1550`), um dauerhaften Zugriff zu behalten.

### Gutartige vs. bösartige Szenarien

| Szenario | Typische Indikatoren | Klassifizierung |
|---|---|---|
| **Unternehmens-Provisionierung via Autopilot / Intune** | Registrierung aus bekanntem Unternehmensnetz oder zugelassenem MDM-Flow, Gerät als `Managed` / `Compliant` markiert. | False Positive (Gutartig) |
| **Wechsel des Firmen-Smartphones / genehmigtes BYOD** | Einzelne iOS/Android-Registrierung zur Geschäftszeit von bekannter Mitarbeiter-IP mit gültigem MFA. | False Positive (Gutartig) |
| **Mehrere Geräte durch denselben Benutzer registriert** | Regulärer Benutzer registriert innerhalb weniger Minuten 3+ Linux-/Windows-Rechner von VPS- oder VPN-IPs. | Kritisches True Positive (`T1098`) |
| **Registrierung direkt nach verdächtigem Login / AitM-Phishing** | Unverwaltetes Privatgerät Minuten nach Unmögliche-Reise- oder *Token-Replay*-Alarm hinzugefügt. | Kritisches True Positive |

---

## 2. KQL-Tipp: Geräteregistrierungen in AuditLogs nachverfolgen

Bei der Übernahme des Incidents in Microsoft Sentinel projiziert die folgende Abfrage zusätzliche Spalten aus `AuditLogs`, um auslösenden Benutzer, Gerätenamen, Geräte-ID, Quell-IP und `CorrelationId` sichtbar zu machen.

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

## 3. Untersuchungsleitfaden: die 5 Pflichtfragen

### 1. Was wurde getan?
Prüfen Sie in `AuditLogs`, welcher Gerätetyp angelegt wurde:
- Handelte es sich um `Add registered device` (BYOD/Workplace Join) oder `Add device` (Entra Joined / Hybrid)?
- Welches Betriebssystem und welcher `DeviceName` stehen in `NewValue`?
- Notieren Sie `DeviceId` und `CorrelationId` für die weitere Korrelation.

### 2. Wer hat es getan?
Analysieren Sie `InitiatorUPN` und `SourceIP`:
- Besitzt das Konto privilegierte Rollen oder Zugriff auf sensible Finanz-/Entwicklungsdaten?
- Stammt die `SourceIP` von einem Cloud-/VPS-Anbieter oder aus einem ungewöhnlichen Land?
- Wie viele aktive Geräte sind für diesen Benutzer bereits in Entra ID registriert?

### 3. Hätte die Person das tun dürfen?
Prüfen Sie die Geräte-Governance im Tenant:
- Darf in den **Device settings** jeder Benutzer Geräte zu Entra ID hinzufügen (`Users may join devices = All`), oder ist dies auf die IT beschränkt?
- Ist MFA für die Geräteregistrierung erzwungen (`Require Multifactor Authentication to register or join devices`)?

### 4. Gibt es ein formelles Change-Ticket?
Gleiche `InitiatorUPN` und `DeviceName` mit dem **ITSM**-System (ServiceNow, Jira Service Management, Freshservice oder Zendesk) ab:
- Liegt ein Ticket für einen Laptop-Tausch, ein neues Mobilgerät oder ein Mitarbeiter-Onboarding vor?
- Stimmt der Hostname mit dem Intune- oder Asset-Inventar überein?

### 5. War die Sitzung legitim?
Prüfen Sie in `SigninLogs` die Sitzung unmittelbar vor der Geräteregistrierung:
- Stammte die vorherige Anmeldung von einem bereits konformen Gerät (`IsCompliant == true`) mit phishing-resistentem MFA, oder von einem unbekannten Browser?

---

## 4. Wo im Portal untersuchen?

Zur Überprüfung des Geräts und der Tenant-Einstellungen im Microsoft Entra admin center (`entra.microsoft.com`):

1. **Gerätedetails prüfen:**
   - Pfad: `Identity > Devices > All devices`.
   - Suchen Sie nach `DeviceName` oder `DeviceId`, um `Join type`, `OS`, `MDM` (Intune vs. `None`), `Compliant` und `Registered`-Zeitstempel zu prüfen.
2. **Alle Geräte des Benutzers kontrollieren:**
   - Pfad: `Identity > Users > All users > [Benutzer] > Devices`.
   - Prüfen Sie auf doppelte Einträge oder untypische Betriebssysteme.
3. **Device Settings im Tenant prüfen:**
   - Pfad: `Identity > Devices > Device settings`.
   - Prüfen Sie **Users may join devices**, **Maximum number of devices per user** und **Require MFA to register or join devices**.

---

## 5. Reaktion, Eindämmung und Post-Incident-Audit

Bei bestätigter unbefugter Geräteregistrierung:

1. **Gerät in Entra ID deaktivieren und entfernen:**
   - Unter `Identity > Devices > All devices > [Gerät]` sofort **Disable** klicken (und nach Beweissicherung **Delete**). Damit wird das ausgestellte *Primary Refresh Token* (PRT) ungültig.
2. **Benutzerkonto eindämmen:**
   - Führen Sie **Revoke sessions** aus, setzen Sie das Passwort zurück und prüfen Sie registrierte MFA-Methoden.
3. **Alle Anmeldungen über die verdächtige `DeviceId` prüfen:**
   - Führen Sie die folgende Abfrage auf `SigninLogs` mit der `DeviceId` aus `AuditLogs` aus, um alle über dieses Gerät genutzten Anwendungen zu erfassen.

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

## 6. Kontroll-Mapping und Compliance

| Framework / Standard | Zugehörige Kontrolle | Praktische Umsetzung |
|---|---|---|
| **MITRE ATT&CK** | `T1098` (Account Manipulation), `T1550` (Use Alternate Auth Material) | Erkennung unbefugter Geräteregistrierungen für PRT-Persistenz. |
| **NIST CSF 2.0** | `PR.AA-03` (Zugriffskontrolle), `DE.CM-03` (Identitätsüberwachung) | Beschränkung von Device Join und kontinuierliche `AuditLogs`-Überwachung. |
| **CIS Controls v8** | `1.1` (Asset-Inventar) / `6.5` (MFA bei Registrierung) | Blockierung unverwalteter Geräte und MFA-Pflicht bei Registrierung. |
| **ISO/IEC 27001:2022** | `A.8.1` (Endbenutzergeräte), `A.8.5` (Sichere Authentifizierung) | Sicherstellen, dass nur freigegebene Endgeräte auf Apps zugreifen. |
| **DSGVO / LGPD** | Art. 32 DSGVO / Art. 46 LGPD | Schutz vor dauerhaftem Zugriff durch unautorisierte Privat-/Fremdhardware. |
