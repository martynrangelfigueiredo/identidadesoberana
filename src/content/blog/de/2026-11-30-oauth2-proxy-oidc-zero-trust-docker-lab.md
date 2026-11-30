---
title: "OAuth2-Proxy und Caddy in Docker und WSL2: Interne SOC-Dashboards mit OIDC schützen"
description: "Praxisleitfaden für OAuth2-Proxy mit Caddy in Docker und WSL2 (Windows Enterprise), um interne Dashboards ohne natives SSO per OIDC und MFA abzusichern."
date: 2026-11-30
categoria: IAM
tags: [oauth2-proxy, oidc, zero-trust, keycloak, caddy, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Viele interne Monitoring-Dashboards, Log-Kollektoren und Labor-Tools besitzen kein natives SSO oder MFA. Dieser Leitfaden zeigt, wie Sie **OAuth2-Proxy** zusammen mit **Caddy** in Docker und WSL2 (Windows Enterprise) einsetzen, um jede Anfrage vorab per OIDC (Keycloak oder Authentik) zu authentifizieren.

---

## 1. Warum ein Identity-Aware Proxy für interne Dashboards?

In Engineering-Umgebungen und lokalen WSL2-Laboren laufen häufig Dienste, deren Weboberfläche nur statische Zugangsdaten oder gar keine Authentifizierung bietet. Ein direkter Netzwerkzugriff erleichtert den *Bypass* von Identitätskontrollen und verhindert zentrale Zugriffsprotokolle.

**OAuth2-Proxy** (ein schlankes *Open-Source*-Projekt in Go) agiert als *Identity-Aware Proxy* vor dem Ziel-Service:
- **Zentrale OIDC-Authentifizierung:** Integration mit Keycloak, Authentik oder Microsoft Entra ID ohne Code-Änderung an der Anwendung.
- **Verschlüsselte Session-Cookies:** Speichert die Sitzung in signierten `HttpOnly`- und `SameSite`-Cookies.
- **Identitäts-Header:** Reicht nach erfolgreicher Prüfung `X-Auth-Request-User`, `X-Auth-Request-Email` und `X-Auth-Request-Groups` an das Backend weiter.
- **100 % Loopback-Betrieb:** Der gesamte Laborverkehr bleibt auf `127.0.0.1` unter Windows Enterprise isoliert.

---

## 2. Voraussetzungen und Isolation in WSL2

| Komponente | Mindestanforderung | Hinweis |
|---|---|---|
| **Host-System** | Windows 10/11 Enterprise mit WSL2 | Aktuelles Ubuntu 22.04/24.04 in WSL2. |
| **Container Engine** | Docker Desktop oder Docker Engine in WSL2 | Isoliertes Bridge-Netzwerk für die Container. |
| **OIDC-Provider** | Lokales Keycloak oder Authentik | Vertraulicher OIDC-Client mit eigenem *Client Secret*. |
| **Offizielle Images** | `quay.io/oauth2-proxy/oauth2-proxy` und `caddy:2-alpine` | Bindung strikt auf `127.0.0.1:8088`. |

---

## 3. OAuth2-Proxy und Caddy mit Docker Compose konfigurieren

Erstellen Sie ein Laborverzeichnis und generieren Sie einen 32-Byte-Schlüssel für die Session-Cookies:

```bash
mkdir -p ~/lab-iap && cd ~/lab-iap
python3 -c 'import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
```

Legen Sie die lokale `.env`-Datei an (niemals in Git einchecken):

```ini
OIDC_ISSUER_URL=http://127.0.0.1:8080/realms/lab-soc
OIDC_CLIENT_ID=oauth2-proxy-soc
OIDC_CLIENT_SECRET=DURCH-STARKES-CLIENT-SECRET-ERSETZEN
COOKIE_SECRET=HIER-32-BYTE-BASE64-KEY-EINFUEGEN
```

Konfigurieren Sie das `Caddyfile` mit `forward_auth`, sodass jede Anfrage zuerst durch OAuth2-Proxy geprüft wird, bevor Caddy an den internen Dienst (`whoami` auf Port `8080`) weiterleitet:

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

Erstellen Sie `compose.yml` mit strikter Bindung an `127.0.0.1`:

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

Starten Sie den Stack und prüfen Sie die Logs:

```bash
docker compose up -d
docker compose logs -f oauth2-proxy
```

---

## 4. Authentifizierungsfluss und Header validieren

Beim Aufruf von `http://127.0.0.1:8088/` ohne aktive Sitzung fragt Caddy `/oauth2/auth` ab, erhält `401 Unauthorized` und leitet auf `/oauth2/start` weiter, wodurch das OIDC-Login bei Keycloak oder Authentik startet.

Nach erfolgreicher MFA-Anmeldung zeigt `whoami` die injizierten Header (`X-Auth-Request-User`, `X-Auth-Request-Email`) an – ohne dass das rohe Access-Token an das Backend weitergereicht wird (`--pass-access-token=false`).

---

## 5. Härtung für Produktionsumgebungen

| Kontrolle | Praktische Empfehlung | Nutzen |
|---|---|---|
| **TLS & Cookie Secure** | In Produktion mit HTTPS (z. B. `step-ca` oder öffentliches TLS) auf `--cookie-secure=true` umstellen. | Schützt Session-Cookies vor unverschlüsselter Übertragung. |
| **Gruppenbeschränkung** | `--allowed-group=soc-analysts` ergänzen und `groups`-Claim im IdP mappen. | Setzt RBAC bereits am Proxy-Perimeter durch. |
| **Header-Schutz** | `app-interno` niemals direkt exponieren; nur Traffic aus dem Proxy-Netz akzeptieren. | Verhindert *Bypass* durch gefälschte `X-Auth-Request-User`-Header. |
| **Secret-Rotation** | `OIDC_CLIENT_SECRET` und `COOKIE_SECRET` in einem lokalen Vault (z. B. OpenBao) rotieren. | Minimiert Risiko bei langlebigen Anmeldegeheimnissen. |

---

## 6. Kontroll-Mapping und Referenzen

- **OAuth2-Proxy Dokumentation:** [OAuth2-Proxy Documentation & OIDC Provider](https://oauth2-proxy.github.io/oauth2-proxy/)
- **Microsoft Learn (WSL2):** [Offizielle Dokumentation zu Windows Subsystem for Linux](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST SP 800-207:** Zero Trust Architecture (Policy Enforcement Point am Anwendungseingang).
- **CIS Controls v8 (`6.3` / `6.5`):** Zentrale MFA-Durchsetzung für administrative und interne Anwendungen.

