---
title: "Falco on Docker and WSL2: Detecting Anomalous Container Runtime Behavior"
description: "Practical guide to running Falco locally on Docker and WSL2 (Windows Enterprise) to detect interactive shells, secret access, and container runtime anomalies."
date: 2026-12-14
categoria: SOC
tags: [falco, cncf, runtime-security, docker, wsl2, threat-hunting, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Static scanners such as Trivy audit container images before launch, but they cannot see what happens once a container is running. This guide shows how to run **Falco** (a CNCF graduated project) locally on Docker and WSL2 to trigger real-time alerts on interactive shells, sensitive file reads, and unexpected processes.

---

## 1. Why monitor container runtime locally?

Even images with zero known CVEs can be abused at runtime through application flaws, exposed ports, or compromised credentials. On Windows Enterprise workstations using Docker and WSL2, monitoring system calls (*syscalls*) and container events closes the gap between static prevention and runtime detection.

**Falco** (open-source, Linux Foundation / CNCF) acts as a lightweight runtime security sensor:
- **YAML rule engine:** Built-in detections for `Terminal shell in container`, writes to `/etc` or `/usr/bin`, credential file reads, and unexpected network activity.
- **Structured JSON output:** Feeds alerts directly into Vector, Grafana Loki, Wazuh, or Shuffle via local files or loopback webhooks.
- **100% local execution:** All telemetry and rule evaluation remain inside your WSL2 lab with zero external upload.

---

## 2. Prerequisites and WSL2 isolation

| Component | Minimum Specification | Notes |
|---|---|---|
| **Host OS** | Windows 10/11 Enterprise with WSL2 | Updated WSL2 kernel (`wsl --update`) running Ubuntu 22.04/24.04. |
| **Container Engine** | Docker Desktop or Docker Engine on WSL2 | Support for `modern_ebpf` driver or container event capture. |
| **Official Image** | `falcosecurity/falco:latest` | Local execution with JSON output in the lab directory. |

---

## 3. Running Falco with Docker Compose on WSL2

Create a dedicated lab directory and add a simple custom rule (`custom_rules.yaml`) alongside Falco's default rule set:

```bash
mkdir -p ~/lab-falco/rules && cd ~/lab-falco
```

Create `rules/custom_rules.yaml` to alert whenever a lab container spawns common network or recon tools (`curl`, `wget`, `nc`):

```yaml
- rule: Lab Outbound Recon Tool in Container
  desc: Detects execution of curl, wget, or nc inside a lab container
  condition: >
    spawned_process and container and
    proc.name in (curl, wget, nc, ncat)
  output: >
    Network tool executed in container
    (user=%user.name command=%proc.cmdline container=%container.name image=%container.image.repository)
  priority: WARNING
  tags: [container, mitre_discovery]
```

Create `compose.yml` configured for JSON output so you can inspect alerts or forward them to Vector/Loki:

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

Start the service and tail the logs:

```bash
docker compose up -d
docker compose logs -f falco
```

> **WSL2 kernel note:** On older WSL2 builds lacking `modern_ebpf` support, verify your kernel version with `wsl --version` on Windows Enterprise. If corporate kernel policies restrict eBPF inside WSL2, run the exact same `compose.yml` inside a standard local Linux VM.

---

## 4. Simulating a suspicious event in the lab

To confirm the sensor captures runtime events, launch an ephemeral test container and spawn a shell or `wget`:

```bash
docker run --rm -it alpine:3.20 sh -c "wget -qO- http://127.0.0.1:1 || true"
```

In `lab-falco` logs, the alert appears as structured JSON containing `rule`, `priority`, `output_fields.container.name`, `output_fields.proc.cmdline`, and `output_fields.user.name`—ready for SIEM correlation.

---

## 5. Rule Tuning and False-Positive Best Practices

| Control | Practical Recommendation | Benefit |
|---|---|---|
| **Image-scoped exceptions** | Use `append: true` on default rules filtering by `container.image.repository` instead of disabling the entire rule. | Keeps attack coverage intact while cutting noise. |
| **Local SIEM routing** | Ship Falco JSON logs to Vector/Loki or Wazuh over loopback. | Correlates container runtime alerts with identity telemetry. |
| **Immutable containers** | Pair Falco monitoring with `read_only: true` and `cap_drop: ["ALL"]` on lab services. | Blocks filesystem tampering before an alert is even needed. |
| **Secret hygiene** | Never pass secrets in environment variables exposed via `/proc`; prefer memory-backed `tmpfs` mounts. | Limits exposure if a running process is inspected. |

---

## 6. Control Mapping and References

- **Falco Official Docs:** [Falco Rules & Modern eBPF Engine](https://falco.org/docs/)
- **Microsoft Learn (WSL2):** [Windows Subsystem for Linux Documentation](https://learn.microsoft.com/en-us/windows/wsl/)
- **MITRE ATT&CK Containers:** `T1609` (Container Administration Command), `T1611` (Escape to Host)
- **NIST CSF 2.0 (`DE.CM-09`):** Continuous monitoring of compute services at runtime.
- **CIS Docker Benchmark:** Auditing container processes, Linux capabilities, and privilege boundaries.

