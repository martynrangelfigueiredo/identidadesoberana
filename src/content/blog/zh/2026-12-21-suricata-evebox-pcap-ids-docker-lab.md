---
title: "在 Docker 和 WSL2 中部署 Suricata 与 EveBox：本地 IDS 与 PCAP 离线分析"
description: "在 Windows Enterprise 的 Docker 和 WSL2 环境中本地运行 Suricata 与 EveBox，结合 Emerging Threats Open 规则离线分析可疑 PCAP 数据包。"
date: 2026-12-21
categoria: SOC
tags: [suricata, evebox, ids, ndr, pcap, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR：** 将可疑网络抓包文件（`.pcap`）上传至第三方在线平台可能会泄露凭据、内部请求头和个人数据。本文演示如何在 Windows Enterprise 的 Docker 与 WSL2 环境中本地运行 **Suricata** 与 **EveBox**，使用 *Emerging Threats Open* 规则离线分析 PCAP，并在 `127.0.0.1` 上直观排查告警。

---

## 1. 为什么在本地搭建 Suricata + EveBox PCAP 分析环境？

在排查钓鱼攻击、C2 心跳通信或数据外泄时，SOC 分析师经常需要分析来自终端或防火墙的 `.pcap` / `.pcapng` 抓包。在本地使用 **Suricata**（OISF 维护的开源 IDS/NSM 引擎）和 **EveBox** 具有显著优势：

- **零证据外泄风险：** 包含令牌、Cookie 或内网 IP 的抓包始终保留在 WSL2 本地工作站中。
- **结构化 `eve.json` 输出：** 除安全告警（`alert`）外，Suricata 还会自动提取 `dns`、`http`、`tls`（SNI 与 JA3/JA4）及 `flow` 元数据。
- **EveBox 轻量可视化分诊：** 通过本地回环 Web 界面按严重级别、规则签名与 IP 快速筛选，无需部署庞大的 SIEM 集群。
- **便于接入其他容器：** 生成的 `eve.json` 可直接转发至实验室中的 Vector/Loki 或 Wazuh。

---

## 2. 前置条件与 WSL2 隔离配置

| 组件 | 最低配置要求 | 说明 |
|---|---|---|
| **宿主机系统** | Windows 10/11 Enterprise（启用 WSL2） | WSL2 中运行已更新的 Ubuntu 22.04/24.04。 |
| **容器引擎** | Docker Desktop 或 WSL2 内置 Docker Engine | 本地挂载 `pcaps/` 与 `logs/` 目录。 |
| **官方镜像** | `jasonish/suricata:latest` 与 `jasonish/evebox:latest` | EveBox 严格绑定至 `127.0.0.1:5636`。 |

---

## 3. 使用 Docker Compose 配置 Suricata 与 EveBox

在 WSL2 中创建实验目录结构：

```bash
mkdir -p ~/lab-ndr/{pcaps,logs,rules} && cd ~/lab-ndr
```

创建 `compose.yml`，让 EveBox 读取 Suricata 生成的日志目录：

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

启动 EveBox 并通过临时 Suricata 容器更新 *Emerging Threats Open* 规则库：

```bash
docker compose up -d evebox
docker run --rm -v ~/lab-ndr/rules:/var/lib/suricata/rules jasonish/suricata:latest suricata-update
```

---

## 4. 在实验环境中离线分析 PCAP 文件

将待测文件（例如 `captura-suspeita.pcap`）放入 `~/lab-ndr/pcaps/`，随后以离线读取模式（`-r`）运行 Suricata 并将结果输出到 `~/lab-ndr/logs/`：

```bash
docker run --rm \
  -v ~/lab-ndr/pcaps:/pcaps:ro \
  -v ~/lab-ndr/logs:/var/log/suricata \
  -v ~/lab-ndr/rules:/var/lib/suricata/rules:ro \
  jasonish/suricata:latest \
  -r /pcaps/captura-suspeita.pcap -l /var/log/suricata
```

数秒后在 Windows 浏览器中打开 `http://127.0.0.1:5636`，EveBox 会按签名聚合展示 `eve.json` 事件：
- **`event_type: alert`** — 命中的威胁签名（C2、漏洞利用、异常 User-Agent）。
- **`event_type: tls`** — 访问的 SNI、TLS 版本及远端服务器证书。
- **`event_type: dns`** — 可疑域名解析或 DNS 隧道特征。

也可直接在 WSL2 终端中使用 `jq` 筛选告警：

```bash
jq -c 'select(.event_type=="alert") | {timestamp, src_ip, dest_ip, alert: .alert.signature, severity: .alert.severity}' ~/lab-ndr/logs/eve.json
```

---

## 5. 运维与隐私保护最佳实践

| 控制项 | 实践建议 | 安全收益 |
|---|---|---|
| **EveBox 访问隔离** | 仅将端口 `5636` 绑定到 `127.0.0.1`，若需共享宿主机请启用 `--authentication`。 | 防止抓包元数据在局域网内意外暴露。 |
| **按案件清理状态** | 每次开始新的 DFIR 调查前清空 `~/lab-ndr/logs/eve.json` 与 SQLite 数据库。 | 避免不同安全事件的证据混杂。 |
| **关闭严格校验和检查** | 对启用 *TCP Offloading* 的抓包添加 `-k none` 参数运行 Suricata。 | 防止离线解析时合法数据包被静默丢弃。 |
| **PII 与敏感数据卫生** | 限制 `pcaps/` 目录权限（`chmod 700 ~/lab-ndr/pcaps`），结案后及时清理抓包。 | 保护数据包中可能包含的凭据、Cookie 与个人数据。 |

---

## 6. 控制映射与参考资料

- **Suricata 官方文档：** [Suricata User Guide & Offline PCAP Processing](https://docs.suricata.io/)
- **EveBox 官方文档：** [EveBox Server & SQLite Datastore](https://evebox.org/docs/)
- **Microsoft Learn (WSL2)：** [Windows Subsystem for Linux 官方文档](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST CSF 2.0 (`DE.CM-01`)：** 持续监控网络流量以识别异常活动。
- **CIS Controls v8 (`13.3` / `13.6`)：** 部署基于网络的入侵检测与网络流日志采集。
