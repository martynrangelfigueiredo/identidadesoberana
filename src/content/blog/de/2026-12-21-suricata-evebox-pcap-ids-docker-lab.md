---
title: "Suricata und EveBox in Docker und WSL2: Lokales IDS und PCAP-Analyse fürs SOC"
description: "Praxisleitfaden für Suricata und EveBox in Docker und WSL2 (Windows Enterprise) zur Offline-Analyse von PCAP-Dateien mit Emerging-Threats-Open-Regeln."
date: 2026-12-21
categoria: SOC
tags: [suricata, evebox, ids, ndr, pcap, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Das Hochladen verdächtiger Netzwerkmitschnitte (`.pcap`) auf Online-Dienste kann Zugangsdaten, interne Header und personenbezogene Daten preisgeben. Dieser Leitfaden zeigt, wie Sie **Suricata** und **EveBox** lokal in Docker und WSL2 (Windows Enterprise) betreiben, um PCAPs offline mit *Emerging Threats Open* auszuwerten und Alarme unter `127.0.0.1` zu prüfen.

---

## 1. Warum eine lokale PCAP-Analyse mit Suricata + EveBox aufbauen?

Bei Untersuchungen von Phishing, C2-*Beaconing* oder Datenabfluss erhalten SOC-Analysten häufig `.pcap`- oder `.pcapng`-Dateien von Endpoints oder Firewalls. Die lokale Auswertung mit **Suricata** (OISF) und **EveBox** bietet klare Vorteile:

- **Keine Preisgabe von Beweismitteln:** Mitschnitte mit Tokens, Cookies oder internen IPs verlassen niemals Ihre WSL2-Workstation.
- **Strukturierte Ausgabe in `eve.json`:** Neben Alerts (`alert`) extrahiert Suricata Metadaten für `dns`, `http`, `tls` (SNI, JA3/JA4) und `flow`.
- **Schnelle Triage in EveBox:** Schlanke Weboberfläche im Loopback zum Filtern nach Schweregrad, Signatur und IP ohne schweren SIEM-Cluster.
- **Direkte Weiterverarbeitung:** Dieselbe `eve.json` lässt sich anschließend in Vector/Loki oder Wazuh einspeisen.

---

## 2. Voraussetzungen und Isolation in WSL2

| Komponente | Mindestanforderung | Hinweis |
|---|---|---|
| **Host-System** | Windows 10/11 Enterprise mit WSL2 | Aktuelles Ubuntu 22.04/24.04 in WSL2. |
| **Container Engine** | Docker Desktop oder Docker Engine in WSL2 | Lokale Mounts für `pcaps/` und `logs/`. |
| **Offizielle Images** | `jasonish/suricata:latest` und `jasonish/evebox:latest` | EveBox strikt auf `127.0.0.1:5636` gebunden. |

---

## 3. Suricata und EveBox mit Docker Compose einrichten

Legen Sie die Laborordner in WSL2 an:

```bash
mkdir -p ~/lab-ndr/{pcaps,logs,rules} && cd ~/lab-ndr
```

Erstellen Sie `compose.yml` für EveBox mit Anbindung an das Suricata-Logverzeichnis:

```yaml
services:
  evebox:
    image: jasonish/evebox:latest
    container_name: lab-evebox
    restart: unless-stopped
    ports:
      - "127.0.0.1:5636:5636"
    volumes:
      - ./logs:/var/log/suricata:ro
    command:
      - server
      - --datastore
      - sqlite
      - --input
      - /var/log/suricata/eve.json
      - --host
      - 0.0.0.0
```

Starten Sie EveBox und laden Sie die aktuellen *Emerging Threats Open*-Regeln über einen temporären Suricata-Container:

```bash
docker compose up -d evebox
docker run --rm -v ~/lab-ndr/rules:/var/lib/suricata/rules jasonish/suricata:latest suricata-update
```

---

## 4. Eine PCAP-Datei offline im Labor verarbeiten

Legen Sie die Datei (z. B. `captura-suspeita.pcap`) in `~/lab-ndr/pcaps/` ab und starten Sie Suricata im Offline-Modus (`-r`), sodass die Ergebnisse in `~/lab-ndr/logs/` geschrieben werden:

```bash
docker run --rm \
  -v ~/lab-ndr/pcaps:/pcaps:ro \
  -v ~/lab-ndr/logs:/var/log/suricata \
  -v ~/lab-ndr/rules:/var/lib/suricata/rules:ro \
  jasonish/suricata:latest \
  -r /pcaps/captura-suspeita.pcap -l /var/log/suricata
```

Öffnen Sie danach `http://127.0.0.1:5636` im Windows-Browser. EveBox gruppiert die Ereignisse aus `eve.json` nach Signatur:
- **`event_type: alert`** — Ausgelöste Signaturen (C2, Exploits, auffällige User-Agents).
- **`event_type: tls`** — Angefragter SNI, TLS-Version und Serverzertifikat.
- **`event_type: dns`** — Verdächtige Domain-Abfragen oder DNS-Tunneling.

Alternativ können Sie `eve.json` direkt im WSL2-Terminal mit `jq` auswerten:

```bash
jq -c 'select(.event_type=="alert") | {timestamp, src_ip, dest_ip, alert: .alert.signature, severity: .alert.severity}' ~/lab-ndr/logs/eve.json
```

---

## 5. Betriebs- und Datenschutz-Best-Practices

| Kontrolle | Praktische Empfehlung | Nutzen |
|---|---|---|
| **EveBox-Isolation** | Port `5636` nur an `127.0.0.1` binden und bei gemeinsam genutzten Hosts `--authentication` aktivieren. | Verhindert unbeabsichtigten Zugriff auf Mitschnitt-Metadaten. |
| **Bereinigung pro Fall** | `~/lab-ndr/logs/eve.json` und die SQLite-Datenbank vor jedem neuen DFIR-Fall leeren. | Verhindert Vermischung verschiedener Vorfälle. |
| **Checksum-Prüfung deaktivieren** | Bei PCAPs mit *TCP Offloading* `-k none` an Suricata übergeben. | Verhindert stilles Verwerfen gültiger Pakete bei der Offline-Analyse. |
| **PII-Hygiene** | Zugriff auf `pcaps/` einschränken (`chmod 700 ~/lab-ndr/pcaps`) und Mitschnitte nach Abschluss löschen. | Schützt enthaltene Zugangsdaten, Cookies und personenbezogene Daten. |

---

## 6. Kontroll-Mapping und Referenzen

- **Suricata Dokumentation:** [Suricata User Guide & Offline PCAP Processing](https://docs.suricata.io/)
- **EveBox Dokumentation:** [EveBox Server & SQLite Datastore](https://evebox.org/docs/)
- **Microsoft Learn (WSL2):** [Offizielle Dokumentation zu Windows Subsystem for Linux](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST CSF 2.0 (`DE.CM-01`):** Kontinuierliche Netzwerküberwachung zur Erkennung anomaler Ereignisse.
- **CIS Controls v8 (`13.3` / `13.6`):** Netzwerkbasierte Intrusion Detection und Flow-Protokollierung.
