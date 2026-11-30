---
title: "OAuth2-Proxy e Caddy em Docker e WSL2: protegendo painéis internos do SOC com OIDC"
description: "Guia prático para implantar o OAuth2-Proxy com Caddy em Docker e WSL2 (Windows Enterprise), adicionando autenticação OIDC e MFA a painéis internos sem SSO nativo."
date: 2026-11-30
categoria: IAM
tags: [oauth2-proxy, oidc, zero-trust, keycloak, caddy, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Diversos painéis internos de monitoramento, coletores e ferramentas de laboratório não possuem SSO ou MFA nativos. Este guia mostra como posicionar o **OAuth2-Proxy** junto ao **Caddy** em Docker e WSL2 (Windows Enterprise) para exigir autenticação OIDC (Keycloak ou Authentik) antes que qualquer requisição alcance o serviço protegido.

---

## 1. Por que usar um Identity-Aware Proxy em painéis internos?

Em ambientes de engenharia e laboratórios locais no WSL2, é comum encontrar serviços que oferecem apenas usuário e senha estáticos — ou nenhuma autenticação — na porta web. Expor essas interfaces diretamente na rede interna facilita o *bypass* de controles de identidade e impede a centralização de logs de acesso.

O **OAuth2-Proxy** (projeto *open-source* escrito em Go) atua como um *Identity-Aware Proxy* leve na borda do serviço:
- **Autenticação OIDC centralizada:** Integra-se a provedores como Keycloak, Authentik ou Microsoft Entra ID sem alterar o código da aplicação protegida.
- **Proteção de sessão com cookies criptografados:** Armazena a sessão autenticada em cookie `HttpOnly`, `Secure` e `SameSite` assinado localmente.
- **Injeção de cabeçalhos de identidade:** Repassa `X-Auth-Request-User`, `X-Auth-Request-Email` e `X-Auth-Request-Groups` ao backend após validar o *token* OIDC.
- **Execução 100% em loopback:** Todo o tráfego de laboratório permanece restrito a `127.0.0.1` no host Windows Enterprise.

---

## 2. Pré-requisitos e isolamento no WSL2

| Componente | Especificação Mínima | Observação |
|---|---|---|
| **Sistema Host** | Windows 10/11 Enterprise com WSL2 | Ubuntu 22.04/24.04 atualizado no WSL2. |
| **Container Engine** | Docker Desktop ou Docker Engine no WSL2 | Rede bridge isolada para os contêineres. |
| **Provedor OIDC** | Keycloak ou Authentik local | Client OIDC confidencial com *Client Secret* dedicado. |
| **Imagens Oficiais** | `quay.io/oauth2-proxy/oauth2-proxy` e `caddy:2-alpine` | Exposição limitada a `127.0.0.1:8443`. |

---

## 3. Configurando o OAuth2-Proxy e Caddy no Docker Compose

Crie um diretório dedicado para o laboratório e gere uma chave de criptografia de 32 bytes para o cookie de sessão (sem reutilizar *secrets* de outros serviços):

```bash
mkdir -p ~/lab-iap && cd ~/lab-iap
python3 -c 'import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
```

Em seguida, crie o arquivo `.env` local (nunca o versione em Git):

```ini
OIDC_ISSUER_URL=http://127.0.0.1:8080/realms/lab-soc
OIDC_CLIENT_ID=oauth2-proxy-soc
OIDC_CLIENT_SECRET=TROQUE-POR-UM-CLIENT-SECRET-FORTE
COOKIE_SECRET=COLE-AQUI-A-CHAVE-BASE64-DE-32-BYTES
```

Defina o `Caddyfile` usando `forward_auth` para validar toda requisição no OAuth2-Proxy antes de encaminhar ao serviço interno (representado aqui pelo contêiner `whoami` na porta `8080`):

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

Crie o arquivo `compose.yml` com vínculo estrito em `127.0.0.1`:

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

Suba o conjunto e verifique os logs:

```bash
docker compose up -d
docker compose logs -f oauth2-proxy
```

---

## 4. Validando o fluxo de autenticação e cabeçalhos

Ao acessar `http://127.0.0.1:8088/` sem sessão ativa, o Caddy consulta `/oauth2/auth`, recebe `401 Unauthorized` e redireciona o navegador para `/oauth2/start`, iniciando o login OIDC no provedor configurado (Keycloak/Authentik).

Após autenticar com MFA, o `whoami` exibirá os cabeçalhos injetados pelo proxy (`X-Auth-Request-User`, `X-Auth-Request-Email`), comprovando que a identidade validada foi entregue sem que o *token* de acesso bruto precisasse ser exposto ao backend (`--pass-access-token=false`).

---

## 5. Endurecimento para ambientes de produção

| Controle | Recomendação Prática | Benefício |
|---|---|---|
| **TLS e Cookie Secure** | Em produção com HTTPS (ex.: `step-ca` ou TLS público), alterar para `--cookie-secure=true`. | Impede captura de cookie de sessão em conexões não cifradas. |
| **Restrição por Grupo** | Adicionar `--allowed-group=soc-analysts` e mapear a claim `groups` no IdP. | Garante controle de acesso baseado em grupos (RBAC) direto na borda. |
| **Proteção de Cabeçalhos** | Nunca expor `app-interno` diretamente na rede externa; aceitar tráfego apenas da rede do proxy. | Evita *bypass* por falsificação manual de `X-Auth-Request-User`. |
| **Rotação de Secrets** | Armazenar `OIDC_CLIENT_SECRET` e `COOKIE_SECRET` em cofre local (ex.: OpenBao) com rotação periódica. | Reduz o risco de comprometimento prolongado de credenciais. |

---

## 6. Mapeamento de Controles e Referências

- **OAuth2-Proxy Official Docs:** [OAuth2-Proxy Documentation & OIDC Provider](https://oauth2-proxy.github.io/oauth2-proxy/)
- **Microsoft Learn (WSL2):** [Documentação oficial do Windows Subsystem for Linux](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST SP 800-207:** Zero Trust Architecture (Policy Enforcement Point na borda da aplicação).
- **CIS Controls v8 (`6.3` / `6.5`):** Exigência de MFA centralizada para aplicações administrativas e internas.

