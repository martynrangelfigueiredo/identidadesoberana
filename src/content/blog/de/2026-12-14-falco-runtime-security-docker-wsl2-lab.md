---
title: "Falco in Docker und WSL2: Erkennung anomaler Runtime-Aktivitäten"
description: "Praxisleitfaden für Falco in Docker und WSL2 (Windows Enterprise) zur Echtzeit-Erkennung von Shell-Zugriffen, Secret-Zugriffen und Container-Anomalien."
date: 2026-12-14
categoria: SOC
tags: [falco, cncf, runtime-security, docker, wsl2, threat-hunting, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Statische Scanner wie Trivy prüfen Images vor dem Start, sehen aber nicht, was während der Laufzeit passiert. Dieser Leitfaden zeigt, wie Sie **Falco** (CNCF-Graduated-Projekt) lokal in Docker und WSL2 betreiben, um interaktive Shells, Zugriffe auf sensible Dateien und unerwartete Prozesse in Echtzeit zu erkennen.

---

## 1. Warum Container-Runtime lokal überwachen?

Selbst Images ohne bekannte CVEs können zur Laufzeit durch Anwendungsfehler oder kompromittierte Zugangsdaten missbraucht werden. In Docker- und WSL2-Umgebungen unter Windows Enterprise schließt die Überwachung von Systemaufrufen (*Syscalls*) und Container-Ereignissen die Lücke zwischen Prävention und Erkennung.

**Falco** (*Open Source*, Linux Foundation / CNCF) fungiert als Sensor für *Runtime Security*:
- **YAML-Regelwerk:** Vorgefertigte Regeln für `Terminal shell in container`, Schreibzugriffe auf `/etc` oder `/usr/bin` und verdächtige Netzwerkverbindungen.
- **Strukturierte JSON-Ausgabe:** Direkte Weiterleitung an Vector, Grafana Loki, Wazuh oder Shuffle über lokale Dateien oder Loopback-Webhooks.
- **100 % lokaler Betrieb:** Alle Ereignisse und Regeln verbleiben lokal in WSL2 ohne externe Telemetrie.

---

## 2. Voraussetzungen und Isolation in WSL2

| Komponente | Mindestanforderung | Hinweis |
|---|---|---|
| **Host-System** | Windows 10/11 Enterprise mit WSL2 | Aktueller WSL2-Kernel (`wsl --update`) mit Ubuntu 22.04/24.04. |
| **Container Engine** | Docker Desktop oder Docker Engine in WSL2 | Unterstützung für `modern_ebpf` oder Docker-Events. |
| **Offizielles Image** | `falcosecurity/falco:latest` | Lokale Ausführung mit JSON-Ausgabe im Laborverzeichnis. |

---

## 3. Falco mit Docker Compose in WSL2 starten

Erstellen Sie ein Laborverzeichnis sowie eine einfache eigene Regel (`custom_rules.yaml`) zusätzlich zum Falco-Standardregelwerk:

```bash
mkdir -p ~/lab-falco/rules && cd ~/lab-falco
```

Erstellen Sie `rules/custom_rules.yaml`, um typische Netzwerk-/Recon-Tools (`curl`, `wget`, `nc`) in Labor-Containern zu melden:

```yaml
- rule: Lab Outbound Recon Tool in Container
  desc: Erkennt die Ausfuehrung von curl, wget oder nc in einem Labor-Container
  condition: >
    spawned_process and container and
    proc.name in (curl, wget, nc, ncat)
  output: >
    Netzwerk-Tool im Container ausgefuehrt
    (user=%user.name command=%proc.cmdline container=%container.name image=%container.image.repository)
  priority: WARNING
  tags: [container, mitre_discovery]
```

Erstellen Sie `compose.yml` mit JSON-Ausgabe für schnelle Analyse oder Anbindung an Vector/Loki:

```yaml
services:
  falco:
    image: falcosecurity/falco:0.39.2
    container_name: lab-falco
    restart: unless-stopped
    privileged: true
    volumes:
      - /var/run/docker.sock:/host/var/run/docker.sock:ro
      - /proc:/host/proc:ro
      - /etc:/host/etc:ro
      - ./rules/custom_rules.yaml:/etc/falco/rules.d/custom_rules.yaml:ro
    command:
      - /usr/bin/falco
      - -o
      - engine.kind=modern_ebpf
      - -o
      - json_output=true
      - -o
      - json_include_output_property=true
```

Starten Sie den Dienst und verfolgen Sie die Logs:

```bash
docker compose up -d
docker compose logs -f falco
```

> **Hinweis zum WSL2-Kernel:** Prüfen Sie bei älteren WSL2-Versionen ohne `modern_ebpf` mit `wsl --version`, ob der Kernel aktuell ist. Falls Unternehmensrichtlinien eBPF im WSL2-Kernel einschränken, testen Sie dieselbe `compose.yml` in einer lokalen Linux-VM.

---

## 4. Verdächtiges Ereignis im Labor simulieren

Um zu prüfen, ob der Sensor *Runtime*-Ereignisse erfasst, starten Sie einen kurzlebigen Test-Container mit interaktiver Shell oder `wget`:

```bash
docker run --rm -it alpine:3.20 sh -c "wget -qO- http://127.0.0.1:1 || true"
```

In den Logs von `lab-falco` erscheint das Ereignis strukturiert als JSON mit `rule`, `priority`, `output_fields.container.name`, `output_fields.proc.cmdline` und `output_fields.user.name`.

---

## 5. Best Practices für Regeln und weniger False Positives

| Kontrolle | Praktische Empfehlung | Nutzen |
|---|---|---|
| **Gezielte Ausnahmen** | `append: true` mit Filter auf `container.image.repository` nutzen, statt ganze Regeln zu deaktivieren. | Erhält Erkennungsabdeckung bei geringem Rauschen. |
| **Lokales SIEM-Routing** | Falco-JSON über Vector/Loki oder Wazuh per Loopback einsammeln. | Korreliert *Runtime*-Alarme mit Identitätslogs. |
| **Unveränderliche Container** | Falco mit `read_only: true` und `cap_drop: ["ALL"]` kombinieren. | Blockiert Dateisystem-Manipulationen präventiv. |
| **Secret-Hygiene** | Keine *Secrets* in Umgebungsvariablen unter `/proc`; besser `tmpfs`-Mounts nutzen. | Begrenzt Auswirkungen bei Prozess-Inspektion. |

---

## 6. Kontroll-Mapping und Referenzen

- **Falco Dokumentation:** [Falco Rules & Modern eBPF Engine](https://falco.org/docs/)
- **Microsoft Learn (WSL2):** [Offizielle Dokumentation zu Windows Subsystem for Linux](https://learn.microsoft.com/en-us/windows/wsl/)
- **MITRE ATT&CK Containers:** `T1609` (Container Administration Command), `T1611` (Escape to Host)
- **NIST CSF 2.0 (`DE.CM-09`):** Kontinuierliche Überwachung von Compute-Workloads zur Laufzeit.
- **CIS Docker Benchmark:** Auditierung von Prozessen, Capabilities und Container-Privilegien.

