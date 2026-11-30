---
title: "在 Docker 和 WSL2 中部署 OAuth2-Proxy 与 Caddy：使用 OIDC 保护内部 SOC 面板"
description: "在 Windows Enterprise 的 Docker 和 WSL2 环境中结合 OAuth2-Proxy 与 Caddy 为无原生 SSO 的内部运维面板接入 OIDC 与 MFA 认证。"
date: 2026-11-30
categoria: IAM
tags: [oauth2-proxy, oidc, zero-trust, keycloak, caddy, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR：** 许多内部监控面板、日志采集界面和实验工具并不支持原生 SSO 或 MFA。本文演示如何在 Windows Enterprise 的 Docker 与 WSL2 中通过 **OAuth2-Proxy** 配合 **Caddy** 搭建身份感知代理，在流量到达后端服务前强制完成 OIDC（Keycloak 或 Authentik）认证。

---

## 1. 为什么在内部面板前部署身份感知代理？

在工程团队与 WSL2 本地实验环境中，不少服务的 Web 界面仅支持静态口令甚至完全无认证。直接开放端口不仅容易造成权限绕过（*Bypass*），也难以保留统一的访问审计日志。

**OAuth2-Proxy**（基于 Go 语言的开源项目）可作为轻量级身份感知代理部署在应用前端：
- **集中式 OIDC 认证：** 无需修改后端应用代码，即可接入 Keycloak、Authentik 或 Microsoft Entra ID。
- **加密会话 Cookie：** 使用本地签名密钥保护 `HttpOnly` 与 `SameSite` 会话 Cookie。
- **身份请求头注入：** 校验 OIDC 令牌后，向后端透传 `X-Auth-Request-User`、`X-Auth-Request-Email` 和 `X-Auth-Request-Groups`。
- **100% 回环隔离运行：** 所有实验流量均限制在 Windows Enterprise 宿主机的 `127.0.0.1`。

---

## 2. 前置条件与 WSL2 隔离配置

| 组件 | 最低配置要求 | 说明 |
|---|---|---|
| **宿主机系统** | Windows 10/11 Enterprise（启用 WSL2） | WSL2 中运行已更新的 Ubuntu 22.04/24.04。 |
| **容器引擎** | Docker Desktop 或 WSL2 内置 Docker Engine | 为代理与后端容器配置专用桥接网络。 |
| **OIDC 提供商** | 本地 Keycloak 或 Authentik | 创建机密客户端并配置独立 *Client Secret*。 |
| **官方镜像** | `quay.io/oauth2-proxy/oauth2-proxy` 与 `caddy:2-alpine` | 仅监听 `127.0.0.1:8088`。 |

---

## 3. 使用 Docker Compose 配置 OAuth2-Proxy 与 Caddy

创建实验目录并生成 32 字节的 Cookie 加密密钥（切勿复用其他服务的 *Secret*）：

```bash
mkdir -p ~/lab-iap && cd ~/lab-iap
python3 -c 'import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
```

创建本地 `.env` 文件（切勿提交至 Git 仓库）：

```ini
OIDC_ISSUER_URL=http://127.0.0.1:8080/realms/lab-soc
OIDC_CLIENT_ID=oauth2-proxy-soc
OIDC_CLIENT_SECRET=替换为高强度-CLIENT-SECRET
COOKIE_SECRET=粘贴上面生成的-32-字节-BASE64-密钥
```

编写 `Caddyfile`，利用 `forward_auth` 在将请求转发给后端服务（以 `whoami` 的 `8080` 端口为例）之前先由 OAuth2-Proxy 校验身份：

```caddyfile
:8088 {
  handle /oauth2/* {
    reverse_proxy oauth2-proxy:4180
  }

  handle {
    forward_auth oauth2-proxy:4180 {
      uri /oauth2/auth
      copy_headers X-Auth-Request-User X-Auth-Request-Email X-Auth-Request-Groups
      @unauthorized status 401
      handle_response @unauthorized {
        redir * /oauth2/start?rd={uri}
      }
    }
    reverse_proxy app-interno:8080
  }
}
```

创建严格绑定至 `127.0.0.1` 的 `compose.yml`：

```yaml
services:
  caddy:
    image: caddy:2-alpine
    container_name: lab-iap-caddy
    restart: unless-stopped
    ports:
      - "127.0.0.1:8088:8088"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
    depends_on:
      - oauth2-proxy
      - app-interno

  oauth2-proxy:
    image: quay.io/oauth2-proxy/oauth2-proxy:v7.7.1
    container_name: lab-iap-proxy
    restart: unless-stopped
    env_file:
      - .env
    command:
      - --provider=oidc
      - --oidc-issuer-url=${OIDC_ISSUER_URL}
      - --client-id=${OIDC_CLIENT_ID}
      - --client-secret=${OIDC_CLIENT_SECRET}
      - --cookie-secret=${COOKIE_SECRET}
      - --cookie-secure=false
      - --http-address=0.0.0.0:4180
      - --email-domain=*
      - --reverse-proxy=true
      - --set-xauthrequest=true
      - --pass-access-token=false

  app-interno:
    image: traefik/whoami:latest
    container_name: lab-iap-app
    restart: unless-stopped
```

启动容器并查看日志：

```bash
docker compose up -d
docker compose logs -f oauth2-proxy
```

---

## 4. 验证认证流程与注入请求头

在未登录状态下访问 `http://127.0.0.1:8088/` 时，Caddy 会向 `/oauth2/auth` 发起校验，收到 `401 Unauthorized` 后自动重定向至 `/oauth2/start` 并拉起 OIDC 登录页。

完成 MFA 认证后，`whoami` 页面会展示代理注入的 `X-Auth-Request-User` 与 `X-Auth-Request-Email` 请求头，且不会向后端暴露原始访问令牌（`--pass-access-token=false`）。

---

## 5. 生产环境安全加固建议

| 控制项 | 实践建议 | 安全收益 |
|---|---|---|
| **TLS 与 Cookie 安全标志** | 在启用 HTTPS（如 `step-ca` 或公网 TLS）的生产环境中改为 `--cookie-secure=true`。 | 防止会话 Cookie 在非加密链路中被截获。 |
| **按用户组限制访问** | 添加 `--allowed-group=soc-analysts` 并在 IdP 中映射 `groups` 声明。 | 在代理边界直接实现基于组的访问控制 (RBAC)。 |
| **后端隔离与请求头防伪** | 切勿直接暴露 `app-interno` 端口，仅允许来自代理网络的流量访问。 | 防止攻击者伪造 `X-Auth-Request-User` 绕过鉴权。 |
| **Secret 轮换** | 将 `OIDC_CLIENT_SECRET` 与 `COOKIE_SECRET` 托管至本地密钥库（如 OpenBao）并定期轮换。 | 降低长期静态凭据泄露带来的风险。 |

---

## 6. 控制映射与参考资料

- **OAuth2-Proxy 官方文档：** [OAuth2-Proxy Documentation & OIDC Provider](https://oauth2-proxy.github.io/oauth2-proxy/)
- **Microsoft Learn (WSL2)：** [Windows Subsystem for Linux 官方文档](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST SP 800-207：** 零信任架构（应用入口策略执行点 PEP）。
- **CIS Controls v8 (`6.3` / `6.5`)：** 为管理后台与内部应用强制实施集中式 MFA。

