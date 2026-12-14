---
title: "在 Docker 和 WSL2 中部署 Grafana Loki 与 Vector：轻量级 SOC 日志集中方案"
description: "在 Windows Enterprise 的 Docker 和 WSL2 环境中搭建基于 Grafana Loki、Vector 与 Grafana 的低内存本地日志分析流水线实战指南。"
date: 2026-12-07
categoria: SOC
tags: [loki, vector, grafana, siem, logs, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR：** 并非所有启用了 WSL2 的 Windows Enterprise 工作站都适合运行庞大的 Elasticsearch/OpenSearch 集群。本文演示如何在 Docker 中本地部署 **Grafana Loki**、**Vector** 与 **Grafana**，以极低资源开销通过 **LogQL** 检索容器与 Syslog 日志，且数据完全保留在本地。

---

## 1. 为什么在本地实验环境选择 Loki + Vector？

传统 SIEM 引擎会对日志正文建立全文倒排索引，而 **Grafana Loki** 仅索引元数据标签（如 `service`、`env`、`severity`），并将日志块压缩存储在磁盘中。配合使用 Rust 编写的高性能采集器 **Vector**，可快速构建轻量级流水线：

- **极低内存占用：** 可与 Keycloak、Wazuh 等实验容器共同稳定运行在 WSL2 默认内存配额内。
- **采集端结构化解析：** Vector 可在写入 Loki 前过滤无效噪声、脱敏敏感字段（PII）并解析 JSON。
- **LogQL 高效检索：** 采用类似 PromQL 的语法快速筛查攻击特征、统计认证失败次数并生成指标。
- **回环网络隔离：** 所有端口（`3000` 和 `3100`）均严格绑定至 `127.0.0.1`。

---

## 2. 前置条件与 WSL2 隔离配置

| 组件 | 最低配置要求 | 说明 |
|---|---|---|
| **宿主机系统** | Windows 10/11 Enterprise（启用 WSL2） | WSL2 中运行已更新的 Ubuntu 22.04/24.04。 |
| **容器引擎** | Docker Desktop 或 WSL2 内置 Docker Engine | 以只读方式挂载 `/var/run/docker.sock` 采集容器日志。 |
| **官方镜像** | `grafana/loki`、`timberio/vector` 与 `grafana/grafana` | 端口严格限制在 `127.0.0.1`。 |

---

## 3. 使用 Docker Compose 启动日志流水线

创建实验目录并编写 Vector 配置文件（`vector.toml`），用于采集本地 Docker 容器日志、附加 `env = "lab"` 标签并转发至 Loki：

```bash
mkdir -p ~/lab-logs && cd ~/lab-logs
```

创建 `vector.toml`：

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

创建严格绑定至 `127.0.0.1` 的 `compose.yml`：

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
      - GF_SECURITY_ADMIN_PASSWORD=替换为高强度密码
      - GF_USERS_ALLOW_SIGN_UP=false
    volumes:
      - grafana_data:/var/lib/grafana
    depends_on:
      - loki

volumes:
  loki_data:
  grafana_data:
```

启动服务并验证 Loki 就绪状态：

```bash
docker compose up -d
curl -s http://127.0.0.1:3100/ready
```

---

## 4. 在 Grafana 中使用 LogQL 检索事件

访问 `http://127.0.0.1:3000`，在 `Connections > Data sources` 中添加 **Loki**（`http://loki:3100`），随后进入 **Explore** 页面。

适用于实验环境安全排查的 **LogQL** 示例：

```logql
{source="docker"} |= "401" or "Unauthorized"
```

按容器统计过去 5 分钟内的认证失败次数：

```logql
sum by (container) (count_over_time({source="docker"} |~ "(?i)(failed|invalid|denied|403)" [5m]))
```

---

## 5. 运维与隐私保护最佳实践

| 控制项 | 实践建议 | 安全收益 |
|---|---|---|
| **标签基数控制** | 切勿将 `IP`、`UserID` 或 `RequestID` 作为 Loki 标签，保留在 JSON 正文中即可。 | 防止索引膨胀与内存耗尽。 |
| **敏感信息脱敏** | 在 Vector 中使用 `del(.parsed.password)` 或脱敏函数后再写入 Loki。 | 避免在日志中意外留存 *Secret* 或令牌。 |
| **本地保留周期** | 实验环境中为 Loki 配置 `retention_period: 168h`（7 天）。 | 控制 WSL2 `ext4.vhdx` 磁盘文件的占用增长。 |
| **只读挂载 Socket** | 在 Vector 中始终以 `:ro` 只读方式挂载 `/var/run/docker.sock`。 | 缩小采集容器的权限与攻击面。 |

---

## 6. 控制映射与参考资料

- **Grafana Loki 官方文档：** [Grafana Loki & LogQL Documentation](https://grafana.com/docs/loki/latest/)
- **Vector 官方文档：** [Vector Remap Language (VRL) & Loki Sink](https://vector.dev/docs/)
- **Microsoft Learn (WSL2)：** [Windows Subsystem for Linux 官方文档](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST CSF 2.0 (`DE.CM-06` / `DE.AE-02`)：** 集中采集并持续分析安全事件日志。
- **CIS Controls v8 (`8.2` / `8.9`)：** 实施带有明确保留策略的集中式审计日志管理。

