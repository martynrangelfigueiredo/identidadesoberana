---
title: "Grafana Loki and Vector on Docker and WSL2: Lightweight Log Centralization for SOC Labs"
description: "Practical guide to building a low-memory local log pipeline with Grafana Loki, Vector, and Grafana on Docker and WSL2 (Windows Enterprise)."
date: 2026-12-07
categoria: SOC
tags: [loki, vector, grafana, siem, logs, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Not every Windows Enterprise workstation running WSL2 has the headroom for a full Elasticsearch/OpenSearch cluster just to test telemetry. This guide shows how to run **Grafana Loki**, **Vector**, and **Grafana** locally in Docker to collect, parse, and query container and Syslog events with **LogQL** at low memory cost and zero external upload.

---

## 1. Why use Loki + Vector in local labs?

While traditional SIEM engines index every word in raw log payloads, **Grafana Loki** indexes only metadata labels (such as `service`, `env`, `severity`) and stores compressed log chunks on disk. Paired with **Vector** (a Rust-based telemetry router), you get a fast, lightweight pipeline:

- **Low memory footprint:** Runs comfortably within default WSL2 memory limits alongside Keycloak or Wazuh.
- **Collector-side parsing:** Vector filters noise, redacts sensitive fields (PII), and parses JSON before forwarding to Loki.
- **LogQL queries:** PromQL-inspired syntax to hunt attack patterns, count auth failures per minute, and derive metrics from logs.
- **Loopback isolation:** All ports (`3000` and `3100`) stay bound strictly to `127.0.0.1`.

---

## 2. Prerequisites and WSL2 isolation

| Component | Minimum Specification | Notes |
|---|---|---|
| **Host OS** | Windows 10/11 Enterprise with WSL2 | Updated Ubuntu 22.04/24.04 inside WSL2. |
| **Container Engine** | Docker Desktop or Docker Engine on WSL2 | Read-only mount on `/var/run/docker.sock` for log collection. |
| **Official Images** | `grafana/loki`, `timberio/vector`, and `grafana/grafana` | Bound strictly to `127.0.0.1`. |

---

## 3. Running the pipeline with Docker Compose

Create a dedicated lab directory and define `vector.toml` to tail local Docker container logs, attach `env = "lab"`, and forward to Loki:

```bash
mkdir -p ~/lab-logs && cd ~/lab-logs
```

Create `vector.toml`:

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

Create `compose.yml` bound strictly to `127.0.0.1`:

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
      - GF_SECURITY_ADMIN_PASSWORD=REPLACE-WITH-STRONG-PASSWORD
      - GF_USERS_ALLOW_SIGN_UP=false
    volumes:
      - grafana_data:/var/lib/grafana
    depends_on:
      - loki

volumes:
  loki_data:
  grafana_data:
```

Start the stack and verify readiness:

```bash
docker compose up -d
curl -s http://127.0.0.1:3100/ready
```

---

## 4. Querying events with LogQL in Grafana

Browse to `http://127.0.0.1:3000`, add **Loki** (`http://loki:3100`) under `Connections > Data sources`, and open **Explore**.

Practical **LogQL** examples for lab security triage:

```logql
{source="docker"} |= "401" or "Unauthorized"
```

To count authentication failures per container in 5-minute windows:

```logql
sum by (container) (count_over_time({source="docker"} |~ "(?i)(failed|invalid|denied|403)" [5m]))
```

---

## 5. Operations and Privacy Best Practices

| Control | Practical Recommendation | Benefit |
|---|---|---|
| **Label Cardinality** | Never use `IP`, `UserID`, or `RequestID` as Loki labels; keep them inside the JSON body. | Prevents index explosion and memory exhaustion. |
| **PII Redaction** | Apply `del(.parsed.password)` or redaction in Vector before shipping to Loki. | Avoids accidentally storing secrets or tokens in logs. |
| **Local Retention** | Set `retention_period: 168h` (7 days) in lab environments. | Controls disk growth of WSL2's `ext4.vhdx`. |
| **Read-Only Socket** | Always mount `/var/run/docker.sock` with `:ro` on Vector. | Reduces the collector container's attack surface. |

---

## 6. Control Mapping and References

- **Grafana Loki Docs:** [Grafana Loki & LogQL Documentation](https://grafana.com/docs/loki/latest/)
- **Vector Docs:** [Vector Remap Language (VRL) & Loki Sink](https://vector.dev/docs/)
- **Microsoft Learn (WSL2):** [Windows Subsystem for Linux Documentation](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST CSF 2.0 (`DE.CM-06` / `DE.AE-02`):** Centralized collection and continuous analysis of event logs.
- **CIS Controls v8 (`8.2` / `8.9`):** Centralized audit log collection with defined retention.

