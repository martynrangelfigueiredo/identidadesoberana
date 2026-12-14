---
title: "Grafana Loki und Vector in Docker und WSL2: Ressourcensparende Log-Zentralisierung fürs SOC"
description: "Praxisleitfaden für eine lokale Log-Pipeline mit Grafana Loki, Vector und Grafana in Docker und WSL2 (Windows Enterprise) bei geringem RAM-Bedarf."
date: 2026-12-07
categoria: SOC
tags: [loki, vector, grafana, siem, logs, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Nicht jede Windows-Enterprise-Workstation mit WSL2 hat genug Ressourcen für einen kompletten Elasticsearch-/OpenSearch-Cluster. Dieser Leitfaden zeigt, wie Sie **Grafana Loki**, **Vector** und **Grafana** lokal in Docker betreiben, um Container- und Syslog-Daten mit **LogQL** sparsam und ohne Cloud-Upload auszuwerten.

---

## 1. Warum Loki + Vector in lokalen Laboren einsetzen?

Während klassische SIEM-Engines jedes Wort im Rohtext indizieren, indiziert **Grafana Loki** nur Metadaten (*Labels* wie `service`, `env`, `severity`) und komprimiert die Log-Blöcke auf der Festplatte. Zusammen mit **Vector** (einem in Rust geschriebenen Telemetrie-Kollektor) entsteht eine schnelle, ressourcenschonende Pipeline:

- **Geringer Speicherbedarf:** Läuft problemlos neben anderen Labor-Containern wie Keycloak oder Wazuh innerhalb des WSL2-Speicherlimits.
- **Strukturiertes Parsing im Kollektor:** Vector filtert Rauschen, maskiert sensible Felder (PII) und parst JSON noch vor der Speicherung in Loki.
- **Abfragen mit LogQL:** PromQL-ähnliche Syntax zur Suche nach Angriffsmustern, Zählung von Auth-Fehlern und Metrik-Ableitung.
- **Loopback-Isolation:** Alle Ports (`3000` und `3100`) sind strikt an `127.0.0.1` gebunden.

---

## 2. Voraussetzungen und Isolation in WSL2

| Komponente | Mindestanforderung | Hinweis |
|---|---|---|
| **Host-System** | Windows 10/11 Enterprise mit WSL2 | Aktuelles Ubuntu 22.04/24.04 in WSL2. |
| **Container Engine** | Docker Desktop oder Docker Engine in WSL2 | Nur-Lese-Zugriff auf `/var/run/docker.sock` für die Log-Erfassung. |
| **Offizielle Images** | `grafana/loki`, `timberio/vector` und `grafana/grafana` | Ports ausschließlich auf `127.0.0.1`. |

---

## 3. Pipeline mit Docker Compose starten

Erstellen Sie ein Laborverzeichnis und definieren Sie die Vector-Konfiguration (`vector.toml`), die lokale Docker-Logs liest, das Label `env = "lab"` ergänzt und an Loki sendet:

```bash
mkdir -p ~/lab-logs && cd ~/lab-logs
```

Erstellen Sie `vector.toml`:

```toml
[sources.docker_logs]
type = "docker_logs"

[transforms.parse_json]
type = "remap"
inputs = ["docker_logs"]
source = '''
.env = "lab"
if is_string(.message) && starts_with(string!(.message), "{") {
  parsed, err = parse_json(.message)
  if err == null {
    .parsed = parsed
  }
}
'''

[sinks.loki_out]
type = "loki"
inputs = ["parse_json"]
endpoint = "http://loki:3100"
encoding.codec = "json"
labels.source = "docker"
labels.env = "{{ env }}"
labels.container = "{{ container_name }}"
```

Erstellen Sie `compose.yml` mit strikter Bindung an `127.0.0.1`:

```yaml
services:
  loki:
    image: grafana/loki:3.3.2
    container_name: lab-loki
    restart: unless-stopped
    ports:
      - "127.0.0.1:3100:3100"
    command: -config.file=/etc/loki/local-config.yaml
    volumes:
      - loki_data:/loki

  vector:
    image: timberio/vector:0.43.1-alpine
    container_name: lab-vector
    restart: unless-stopped
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./vector.toml:/etc/vector/vector.toml:ro
    depends_on:
      - loki

  grafana:
    image: grafana/grafana:11.4.0
    container_name: lab-grafana
    restart: unless-stopped
    ports:
      - "127.0.0.1:3000:3000"
    environment:
      - GF_SECURITY_ADMIN_USER=admin
      - GF_SECURITY_ADMIN_PASSWORD=DURCH-STARKES-PASSWORT-ERSETZEN
      - GF_USERS_ALLOW_SIGN_UP=false
    volumes:
      - grafana_data:/var/lib/grafana
    depends_on:
      - loki

volumes:
  loki_data:
  grafana_data:
```

Starten Sie den Stack und prüfen Sie den Status:

```bash
docker compose up -d
curl -s http://127.0.0.1:3100/ready
```

---

## 4. Ereignisse mit LogQL in Grafana abfragen

Öffnen Sie `http://127.0.0.1:3000`, fügen Sie **Loki** (`http://loki:3100`) unter `Connections > Data sources` hinzu und wechseln Sie zu **Explore**.

Praktische **LogQL**-Beispiele für die Sicherheits-Triage im Labor:

```logql
{source="docker"} |= "401" or "Unauthorized"
```

Um Authentifizierungsfehler pro Container in 5-Minuten-Fenstern zu zählen:

```logql
sum by (container) (count_over_time({source="docker"} |~ "(?i)(failed|invalid|denied|403)" [5m]))
```

---

## 5. Betriebs- und Datenschutz-Best-Practices

| Kontrolle | Praktische Empfehlung | Nutzen |
|---|---|---|
| **Label-Kardinalität** | Niemals `IP`, `UserID` oder `RequestID` als Loki-Label nutzen; im JSON-Body belassen. | Verhindert Index-Explosion und hohen RAM-Verbrauch. |
| **PII-Bereinigung** | `del(.parsed.password)` oder Redaction in Vector vor dem Versand anwenden. | Verhindert versehentliches Speichern von *Secrets* oder Tokens. |
| **Lokale Aufbewahrung** | `retention_period: 168h` (7 Tage) im Labor konfigurieren. | Begrenzt das Wachstum der WSL2-Datei `ext4.vhdx`. |
| **Read-Only Socket** | `/var/run/docker.sock` in Vector immer mit `:ro` einbinden. | Minimiert die Angriffsfläche des Kollektor-Containers. |

---

## 6. Kontroll-Mapping und Referenzen

- **Grafana Loki Dokumentation:** [Grafana Loki & LogQL Documentation](https://grafana.com/docs/loki/latest/)
- **Vector Dokumentation:** [Vector Remap Language (VRL) & Loki Sink](https://vector.dev/docs/)
- **Microsoft Learn (WSL2):** [Offizielle Dokumentation zu Windows Subsystem for Linux](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST CSF 2.0 (`DE.CM-06` / `DE.AE-02`):** Zentrale Erfassung und kontinuierliche Analyse von Ereignislogs.
- **CIS Controls v8 (`8.2` / `8.9`):** Zentrale Audit-Log-Sammlung mit definierter Aufbewahrung.

