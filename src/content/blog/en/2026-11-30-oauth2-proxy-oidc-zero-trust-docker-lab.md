---
title: "OAuth2-Proxy and Caddy on Docker and WSL2: Protecting Internal SOC Dashboards with OIDC"
description: "Practical guide to deploying OAuth2-Proxy with Caddy on Docker and WSL2 (Windows Enterprise) to add OIDC and MFA authentication in front of internal dashboards."
date: 2026-11-30
categoria: IAM
tags: [oauth2-proxy, oidc, zero-trust, keycloak, caddy, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Many internal monitoring dashboards, log collectors, and lab tools lack native SSO or MFA. This guide shows how to place **OAuth2-Proxy** behind **Caddy** on Docker and WSL2 (Windows Enterprise) so every request is authenticated via OIDC (Keycloak or Authentik) before reaching the backend service.

---

## 1. Why put an Identity-Aware Proxy in front of internal dashboards?

In engineering environments and local WSL2 labs, web interfaces often rely on static credentials—or no authentication at all. Exposing those ports directly on an internal network invites access-control bypasses and leaves gaps in centralized audit logs.

**OAuth2-Proxy** (an open-source Go project) acts as a lightweight Identity-Aware Proxy at the application edge:
- **Centralized OIDC authentication:** Integrates with Keycloak, Authentik, or Microsoft Entra ID without modifying backend application code.
- **Encrypted session cookies:** Stores authenticated sessions in locally signed `HttpOnly` and `SameSite` cookies.
- **Identity header injection:** Forwards `X-Auth-Request-User`, `X-Auth-Request-Email`, and `X-Auth-Request-Groups` after validating the OIDC token.
- **100% loopback isolation:** All lab traffic stays confined to `127.0.0.1` on the Windows Enterprise host.

---

## 2. Prerequisites and WSL2 isolation

| Component | Minimum Specification | Notes |
|---|---|---|
| **Host OS** | Windows 10/11 Enterprise with WSL2 | Updated Ubuntu 22.04/24.04 inside WSL2. |
| **Container Engine** | Docker Desktop or Docker Engine on WSL2 | Isolated bridge network for lab containers. |
| **OIDC Provider** | Local Keycloak or Authentik | Confidential OIDC client with a dedicated *Client Secret*. |
| **Official Images** | `quay.io/oauth2-proxy/oauth2-proxy` and `caddy:2-alpine` | Bound strictly to `127.0.0.1:8088`. |

---

## 3. Configuring OAuth2-Proxy and Caddy with Docker Compose

Create a dedicated lab directory and generate a 32-byte encryption key for session cookies (never reuse secrets from other services):

```bash
mkdir -p ~/lab-iap && cd ~/lab-iap
python3 -c 'import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
```

Create a local `.env` file (never commit this file to Git):

```ini
OIDC_ISSUER_URL=http://127.0.0.1:8080/realms/lab-soc
OIDC_CLIENT_ID=oauth2-proxy-soc
OIDC_CLIENT_SECRET=REPLACE-WITH-STRONG-CLIENT-SECRET
COOKIE_SECRET=PASTE-32-BYTE-BASE64-KEY-HERE
```

Define `Caddyfile` using `forward_auth` so Caddy validates every request against OAuth2-Proxy before proxying to the internal backend (`whoami` on port `8080`):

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

Create `compose.yml` bound strictly to `127.0.0.1`:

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

Start the stack and inspect the logs:

```bash
docker compose up -d
docker compose logs -f oauth2-proxy
```

---

## 4. Validating the authentication flow and headers

When browsing to `http://127.0.0.1:8088/` without an active session, Caddy queries `/oauth2/auth`, receives `401 Unauthorized`, and redirects the browser to `/oauth2/start`, initiating OIDC login at your configured provider (Keycloak or Authentik).

After completing MFA, `whoami` displays the injected headers (`X-Auth-Request-User`, `X-Auth-Request-Email`), confirming verified identity delivery without exposing raw access tokens to the backend (`--pass-access-token=false`).

---

## 5. Production Hardening

| Control | Practical Recommendation | Benefit |
|---|---|---|
| **TLS & Cookie Secure** | In HTTPS production setups (e.g., `step-ca` or public TLS), switch to `--cookie-secure=true`. | Prevents session cookie interception over unencrypted links. |
| **Group Restrictions** | Add `--allowed-group=soc-analysts` and map the `groups` claim in your IdP. | Enforces group-based RBAC directly at the proxy edge. |
| **Header Protection** | Never expose `app-interno` directly; accept traffic only from the proxy network. | Blocks bypass attempts via spoofed `X-Auth-Request-User` headers. |
| **Secret Rotation** | Store `OIDC_CLIENT_SECRET` and `COOKIE_SECRET` in a local vault (e.g., OpenBao) and rotate periodically. | Reduces exposure window for static credentials. |

---

## 6. Control Mapping and References

- **OAuth2-Proxy Official Docs:** [OAuth2-Proxy Documentation & OIDC Provider](https://oauth2-proxy.github.io/oauth2-proxy/)
- **Microsoft Learn (WSL2):** [Windows Subsystem for Linux Documentation](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST SP 800-207:** Zero Trust Architecture (Policy Enforcement Point at the application edge).
- **CIS Controls v8 (`6.3` / `6.5`):** Enforcing centralized MFA for administrative and internal applications.

