---
title: "在 Docker 和 WSL2 中部署 Falco：容器运行时异常行为检测"
description: "在 Windows Enterprise 的 Docker 和 WSL2 环境中本地部署 Falco，实时检测容器内交互式 Shell、敏感文件读取与异常进程行为。"
date: 2026-12-14
categoria: SOC
tags: [falco, cncf, runtime-security, docker, wsl2, threat-hunting, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR：** Trivy 等静态扫描工具只能在容器启动前检查镜像漏洞，却无法感知容器运行后的动态入侵。本文演示如何在 Windows Enterprise 的 Docker 与 WSL2 环境中本地运行 **Falco**（CNCF 毕业项目），实时捕获容器内启动交互式 Shell、读取敏感凭据或异常外连等运行时安全事件。

---

## 1. 为什么在本地实验环境监控容器运行时？

即使镜像本身没有已知 CVE，运行期间仍可能因应用漏洞或凭据滥用而被入侵。在 WSL2 的 Docker 环境中监控系统调用（*Syscalls*）与容器事件，能够补齐静态扫描与动态检测之间的盲区。

**Falco**（Linux Foundation / CNCF 开源项目）提供轻量级运行时安全感知能力：
- **基于 YAML 的检测规则：** 内置检测 `Terminal shell in container`、篡改 `/etc` 或 `/usr/bin`、读取敏感凭据及异常网络行为的规则集。
- **结构化 JSON 输出：** 可通过本地文件或回环 Webhook 直接对接 Vector、Grafana Loki、Wazuh 或 Shuffle。
- **100% 本地运行：** 所有事件采集与规则匹配均在 WSL2 本地完成，不向外部上传遥测数据。

---

## 2. 前置条件与 WSL2 隔离配置

| 组件 | 最低配置要求 | 说明 |
|---|---|---|
| **宿主机系统** | Windows 10/11 Enterprise（启用 WSL2） | 通过 `wsl --update` 更新内核，运行 Ubuntu 22.04/24.04。 |
| **容器引擎** | Docker Desktop 或 WSL2 内置 Docker Engine | 支持 `modern_ebpf` 驱动或容器事件采集。 |
| **官方镜像** | `falcosecurity/falco:latest` | 在本地实验目录输出结构化 JSON 告警。 |

---

## 3. 在 WSL2 中使用 Docker Compose 启动 Falco

创建实验目录，并在 Falco 默认规则之外新增一条自定义检测规则（`custom_rules.yaml`）：

```bash
mkdir -p ~/lab-falco/rules && cd ~/lab-falco
```

创建 `rules/custom_rules.yaml`，用于捕获实验容器内执行 `curl`、`wget` 或 `nc` 等网络探测工具的行为：

```yaml
- rule: Lab Outbound Recon Tool in Container
  desc: 检测实验容器内执行 curl、wget 或 nc 等网络工具
  condition: >
    spawned_process and container and
    proc.name in (curl, wget, nc, ncat)
  output: >
    容器内执行网络工具
    (user=%user.name command=%proc.cmdline container=%container.name image=%container.image.repository)
  priority: WARNING
  tags: [container, mitre_discovery]
```

编写启用 JSON 输出的 `compose.yml`，便于快速排查或接入 Vector/Loki：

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

启动服务并实时查看日志：

```bash
docker compose up -d
docker compose logs -f falco
```

> **WSL2 内核提示：** 若较旧的 WSL2 环境不支持 `modern_ebpf`，请先在 Windows 终端检查 `wsl --version` 并更新内核；如遇企业策略限制，可在本地标准 Linux 虚拟机中使用同一份 `compose.yml` 进行验证。

---

## 4. 在实验环境中模拟触发异常事件

启动一个临时测试容器并运行交互式 Shell 或 `wget`，验证 Falco 是否正常捕获运行时事件：

```bash
docker run --rm -it alpine:3.20 sh -c "wget -qO- http://127.0.0.1:1 || true"
```

在 `lab-falco` 日志中将立即看到结构化 JSON 告警，包含 `rule`、`priority`、`output_fields.container.name`、`output_fields.proc.cmdline` 与 `output_fields.user.name`，可直接用于 SIEM 关联。

---

## 5. 规则调优与降低误报最佳实践

| 控制项 | 实践建议 | 安全收益 |
|---|---|---|
| **按镜像精细豁免** | 使用 `append: true` 按 `container.image.repository` 过滤已知噪声，而非整条关闭规则。 | 在降低误报的同时保留攻击检测覆盖度。 |
| **接入本地 SIEM** | 通过回环地址将 Falco JSON 日志转发至 Vector/Loki 或 Wazuh。 | 将容器运行时告警与身份认证日志统一关联。 |
| **容器不可变加固** | 配合 `read_only: true` 与 `cap_drop: ["ALL"]` 约束实验服务权限。 | 在告警触发前即阻断磁盘篡改风险。 |
| **Secret 安全卫生** | 避免将 *Secret* 明文放入 `/proc` 可见的环境变量，优先使用 `tmpfs` 内存挂载。 | 降低进程被检查时的凭据泄露面。 |

---

## 6. 控制映射与参考资料

- **Falco 官方文档：** [Falco Rules & Modern eBPF Engine](https://falco.org/docs/)
- **Microsoft Learn (WSL2)：** [Windows Subsystem for Linux 官方文档](https://learn.microsoft.com/en-us/windows/wsl/)
- **MITRE ATT&CK Containers：** `T1609`（容器管理命令）、`T1611`（逃逸至宿主机）
- **NIST CSF 2.0 (`DE.CM-09`)：** 对计算工作负载实施持续运行时安全监控。
- **CIS Docker Benchmark：** 审计容器进程、Linux Capabilities 与权限边界。

