---
title: "Suricata and EveBox on Docker and WSL2: Local IDS and Offline PCAP Analysis for SOC"
description: "Practical guide to running Suricata and EveBox locally on Docker and WSL2 (Windows Enterprise) to inspect PCAP captures with Emerging Threats Open rules."
date: 2026-12-21
categoria: SOC
tags: [suricata, evebox, ids, ndr, pcap, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Uploading suspicious network captures (`.pcap`) to third-party online services can expose credentials, internal headers, and personal data. This guide shows how to run **Suricata** and **EveBox** locally on Docker and WSL2 (Windows Enterprise) to analyze PCAP files offline with *Emerging Threats Open* signatures and triage alerts on `127.0.0.1`.

---

## 1. Why build a local PCAP analyzer with Suricata + EveBox?

During phishing, C2 beaconing, or exfiltration investigations, SOC analysts frequently receive `.pcap` or `.pcapng` captures from endpoints or firewalls. Analyzing them locally with **Suricata** (an OISF open-source IDS/NSM engine) and **EveBox** brings immediate benefits:

- **Zero evidence leakage:** Captures containing tokens, cookies, or internal IPs never leave your WSL2 workstation.
- **Rich `eve.json` output:** Beyond alerts (`alert`), Suricata extracts `dns`, `http`, `tls` (SNI and JA3/JA4), and `flow` metadata.
- **Fast visual triage with EveBox:** Lightweight loopback web UI to filter alerts by severity, signature, and IP without deploying a heavy SIEM cluster.
- **Easy pipeline integration:** The resulting `eve.json` can be ingested directly into your lab's Vector/Loki or Wazuh instance.

---

## 2. Prerequisites and WSL2 isolation

| Component | Minimum Specification | Notes |
|---|---|---|
| **Host OS** | Windows 10/11 Enterprise with WSL2 | Updated Ubuntu 22.04/24.04 inside WSL2. |
| **Container Engine** | Docker Desktop or Docker Engine on WSL2 | Local volume mounts for `pcaps/` and `logs/`. |
| **Official Images** | `jasonish/suricata:latest` and `jasonish/evebox:latest` | EveBox bound strictly to `127.0.0.1:5636`. |

---

## 3. Setting up Suricata and EveBox with Docker Compose

Create the lab directory structure inside WSL2:

```bash
mkdir -p ~/lab-ndr/{pcaps,logs,rules} && cd ~/lab-ndr
```

Create `compose.yml` pointing EveBox to the Suricata log directory:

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

Start EveBox and fetch the latest *Emerging Threats Open* rules using an ephemeral Suricata container:

```bash
docker compose up -d evebox
docker run --rm -v ~/lab-ndr/rules:/var/lib/suricata/rules jasonish/suricata:latest suricata-update
```

---

## 4. Processing an offline PCAP file in the lab

Place your capture (for example, `captura-suspeita.pcap`) inside `~/lab-ndr/pcaps/` and run Suricata in offline mode (`-r`), writing output to `~/lab-ndr/logs/`:

```bash
docker run --rm \
  -v ~/lab-ndr/pcaps:/pcaps:ro \
  -v ~/lab-ndr/logs:/var/log/suricata \
  -v ~/lab-ndr/rules:/var/lib/suricata/rules:ro \
  jasonish/suricata:latest \
  -r /pcaps/captura-suspeita.pcap -l /var/log/suricata
```

Within seconds, open `http://127.0.0.1:5636` in your Windows browser. EveBox groups `eve.json` events by signature so you can quickly filter:
- **`event_type: alert`** — Triggered signatures (C2, exploits, anomalous User-Agents).
- **`event_type: tls`** — Requested SNI, TLS version, and remote server certificate details.
- **`event_type: dns`** — Suspicious domain lookups or DNS tunneling patterns.

You can also query `eve.json` directly in your WSL2 terminal with `jq`:

```bash
jq -c 'select(.event_type=="alert") | {timestamp, src_ip, dest_ip, alert: .alert.signature, severity: .alert.severity}' ~/lab-ndr/logs/eve.json
```

---

## 5. Operations and Privacy Best Practices

| Control | Practical Recommendation | Benefit |
|---|---|---|
| **EveBox Isolation** | Bind port `5636` strictly to `127.0.0.1` and enable `--authentication` on shared hosts. | Prevents accidental network exposure of capture metadata. |
| **Per-Case Cleanup** | Clear `~/lab-ndr/logs/eve.json` and the SQLite database before starting a new DFIR case. | Prevents mixing telemetry across unrelated incidents. |
| **Disable Strict Checksums** | Pass `-k none` to Suricata when analyzing PCAPs recorded with *TCP offloading*. | Prevents silently dropping valid packets during offline inspection. |
| **PII Hygiene** | Restrict permissions on `pcaps/` (`chmod 700 ~/lab-ndr/pcaps`) and delete captures once closed. | Protects credentials, cookies, and personal data inside packets. |

---

## 6. Control Mapping and References

- **Suricata Official Docs:** [Suricata User Guide & Offline PCAP Processing](https://docs.suricata.io/)
- **EveBox Docs:** [EveBox Server & SQLite Datastore](https://evebox.org/docs/)
- **Microsoft Learn (WSL2):** [Windows Subsystem for Linux Documentation](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST CSF 2.0 (`DE.CM-01`):** Continuous network monitoring to detect anomalous events.
- **CIS Controls v8 (`13.3` / `13.6`):** Network-based intrusion detection and network flow log collection.
