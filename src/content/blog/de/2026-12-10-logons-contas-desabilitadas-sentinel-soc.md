---
title: "Anmeldeversuche auf deaktivierte Konten in Microsoft Security: Triage mit Entra ID und Sentinel"
description: "Operatives Microsoft Security Playbook für SOC-Analysten zur Untersuchung von IPs mit Anmeldeversuchen auf deaktivierte Konten in Entra ID mit Sentinel und KQL."
date: 2026-12-10
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, threat-hunting, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR:** Deaktivierte Konten ehemaliger Mitarbeitender in Microsoft Entra ID wirken als hochpräzise passive Sensoren. Sammelt dieselbe IP mehrere `50057`-Fehler (*User account is disabled*) über verschiedene Konten hinweg, deutet das stark auf *Credential Stuffing* oder *Password Spraying* mit veralteten Listen hin. Dieses Playbook zeigt die Untersuchung in **Microsoft Security** mit Microsoft Sentinel, KQL (`SigninLogs`), ITSM-Abgleich und Eindämmung.

---

## 1. Was bedeutet dieser Vorfall?

Im **Microsoft Security**-Ökosystem überwacht Microsoft Sentinel die Tabelle `SigninLogs` auf IP-Adressen, die in kurzer Zeit mehrere Fehlversuche mit `ResultType == "50057"` (Benutzerkonto im Verzeichnis deaktiviert) erzeugen.

Wie im [Erkennungskatalog von Microsoft Sentinel auf Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) und der [offiziellen Fehlercode-Referenz für Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/platform/reference-error-codes) dokumentiert, greifen legitime Benutzer selten gleichzeitig auf Dutzende deaktivierte Konten zu. Dieses Muster weist auf automatisierte Scans mit geleakten Zugangsdaten hin (`MITRE ATT&CK T1110.004` *Credential Stuffing* / `T1110.003` *Password Spraying*).

### Gutartige vs. bösartige Szenarien

| Szenario | Typische Indikatoren | Klassifizierung |
|---|---|---|
| **Altes Gerät oder Skript eines ehemaligen Mitarbeiters** | Nur 1 deaktiviertes Konto erzeugt wiederholt `50057` von bekannter Unternehmens-/VPN-IP oder Altgerät im Cache. | False Positive (Gutartig – Cache bereinigen) |
| **Drittanbieter-Dienst synchronisiert beendetes Konto** | Zugelassene SaaS-App fragt kürzlich deaktiviertes Konto von bekannter Hersteller-IP ab. | False Positive (Gutartig – JML-Prozess anpassen) |
| **Scan mehrerer deaktivierter UPNs von externer IP** | Dieselbe `IPAddress` (VPS, kommerzielles VPN oder Proxy) trifft 3+ verschiedene Konten mit `ResultType == "50057"`. | True Positive (`T1110.003` / `T1110.004`) |
| **IP trifft deaktivierte Konten und ein aktives Konto** | Dieselbe `IPAddress` zeigt `50057` bei Ex-Mitarbeitenden sowie `0` oder `50076` (MFA angefordert) bei aktivem Konto. | Kritisches True Positive (Gültiges Passwort gefährdet) |

---

## 2. KQL-Tipp: IPs mit Anmeldeversuchen an deaktivierten Konten in SigninLogs prüfen

Bei der Übernahme des Incidents in Microsoft Sentinel projiziert und gruppiert die folgende Abfrage `SigninLogs` nach `IPAddress`, um betroffene Konten, anvisierte Apps und Quellregionen sichtbar zu machen.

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

## 3. Untersuchungsleitfaden: die 5 Pflichtfragen

### 1. Was wurde getan?
Prüfen Sie, ob die `IPAddress` nur `50057`-Fehler ausgelöst oder auch andere Konten mit abweichenden Ergebnissen getestet hat:
- Gab es von derselben IP erfolgreiche Logins (`ResultType == "0"`) oder `50076` (MFA ausstehend – Passwort war korrekt!)?
- Welcher Client (`ClientAppUsed` / `UserAgent`) wurde verwendet (moderner Browser, `python-requests` oder Legacy-Protokoll)?

### 2. Wer hat es getan?
Bewerten Sie die Herkunft der `IPAddress`:
- Gehört die IP zu einem Cloud-/VPS-Anbieter, einem anonymen VPN-Exit oder einem ungewöhnlichen Netz?
- Deuten `UserAgent` und Zeitabstände auf automatisierte Massenabfragen hin?

### 3. Hätte die Person das tun dürfen?
Prüfen Sie den Zustand der Konten und der Abwehrmechanismen:
- Sind alle Konten ausgeschiedener Mitarbeitender konsequent mit `AccountEnabled == false` und widerrufenen Sitzungen versehen?
- Sind *Microsoft Entra Password Protection* und *Smart Lockout* aktiv?

### 4. Gibt es ein formelles Change-Ticket?
Gleiche Einzelfälle mit dem **ITSM**-System (ServiceNow, Jira Service Management, Freshservice oder Zendesk) ab:
- Gibt es ein aktuelles Offboarding-Ticket, bei dem noch ein Firmengerät oder gecachte App-Anmeldung aktiv ist?
- Bei mehreren getroffenen deaktivierten UPNs durch eine externe IP gibt es keinen legitimen Geschäftsbedarf.

### 5. War die Sitzung legitim?
Prüfen Sie, ob ein aktives Konto über dieselbe IP eine Sitzung öffnen konnte:
- Erzielte die IP bei irgendeinem aktiven Konto `ResultType == "0"`, sind Passwort und ggf. Token kompromittiert.

---

## 4. Wo im Portal untersuchen?

Zur Prüfung im Microsoft Entra admin center (`entra.microsoft.com`):

1. **Anmeldeprotokolle nach Fehlercode filtern:**
   - Pfad: `Identity > Monitoring & health > Sign-in logs`.
   - Setzen Sie `Sign-in error code` = `50057`, identifizieren Sie die verdächtige IP und filtern Sie anschließend nur nach dieser `IP address`, um alle Versuche inklusive Erfolge zu sehen.
2. **Status deaktivierter Konten prüfen:**
   - Pfad: `Identity > Users > All users` – prüfen Sie `Account enabled = No`.
3. **Brute-Force- und Risiko-Erkennungen prüfen:**
   - Pfad: `Protection > Identity Protection > Risky users` und `Risk detections`.

---

## 5. Reaktion, Eindämmung und Post-Incident-Audit

Falls dieselbe IP aktive Konten getroffen oder eine Anmeldung erfolgreich abgeschlossen hat:

1. **Alle Ergebnisse dieser IP für aktive Konten prüfen:**
   - Führen Sie die folgende Abfrage auf `SigninLogs` mit der verdächtigen IP aus, um sämtliche Resultate (`0`, `50076`, `50126`, `50057`) der letzten 48 Stunden anzuzeigen.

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

2. **Aktive Konten mit Passworttreffer (`0` oder `50076`) eindämmen:**
   - Führen Sie in Entra ID sofort **Revoke sessions** aus, erzwingen Sie einen Passwort-Reset und prüfen Sie MFA-Methoden.
3. **Angreifer-IP blockieren:**
   - Nehmen Sie die `IPAddress` bei reiner VPS-/Angriffsinfrastruktur in eine blockierte *Named Location* im Conditional Access auf.

---

## 6. Kontroll-Mapping und Compliance

| Framework / Standard | Zugehörige Kontrolle | Praktische Umsetzung |
|---|---|---|
| **MITRE ATT&CK** | `T1110.003` (Password Spraying), `T1110.004` (Credential Stuffing) | Nutzung deaktivierter Konten als Frühwarnsensor für Scans. |
| **NIST CSF 2.0** | `DE.CM-03` (Identitätsüberwachung), `RS.AN-03` (Incident-Analyse) | Korrelation von `50057`-Fehlern mit erfolgreichen Logins derselben IP. |
| **CIS Controls v8** | `5.3` (Kontodeaktivierung) / `8.5` (Detaillierte Logs) | Konsequenter JML-Offboarding-Prozess und `SigninLogs`-Auswertung. |
| **ISO/IEC 27001:2022** | `A.5.18` (Zugriffsrechte), `A.8.16` (Aktivitätsüberwachung) | Auditierung von Zugriffsversuchen auf inaktive Identitäten. |
| **DSGVO / LGPD** | Art. 32 DSGVO / Art. 46 LGPD | Schutz vor Kontoübernahmen durch geleakte Zugangsdaten. |

