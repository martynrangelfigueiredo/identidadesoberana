---
title: "Grafana Loki e Vector em Docker e WSL2: centralização leve de logs para o SOC"
description: "Guia prático para montar um pipeline local de coleta e busca de logs com Grafana Loki, Vector e Grafana em Docker e WSL2 (Windows Enterprise) com baixo consumo de RAM."
date: 2026-12-07
categoria: SOC
tags: [loki, vector, grafana, siem, logs, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Nem toda estação Windows Enterprise com WSL2 comporta um cluster Elasticsearch/OpenSearch completo para testes rápidos de telemetria. Este guia mostra como subir **Grafana Loki**, **Vector** e **Grafana** localmente em Docker para coletar, estruturar e consultar logs de contêineres e Syslog com **LogQL** usando poucos recursos e zero envio externo.

---

## 1. Por que usar Loki + Vector em laboratórios locais?

Enquanto motores tradicionais de SIEM indexam cada palavra do texto bruto, o **Grafana Loki** indexa apenas metadados (*labels* como `service`, `env`, `severity`) e comprime os blocos de log em disco. Combinado ao **Vector** (coletor e roteador de telemetria escrito em Rust), você obtém um *pipeline* rápido e econômico:

- **Baixo consumo de memória:** Roda confortavelmente dentro da cota padrão do WSL2 junto a outros serviços como Keycloak ou Wazuh.
- **Parsing estruturado no coletor:** O Vector permite filtrar ruído, mascarar campos sensíveis (PII) e extrair JSON antes mesmo de enviar os eventos ao Loki.
- **Consultas com LogQL:** Sintaxe inspirada em PromQL para filtrar padrões de ataque, contar falhas de autenticação por minuto e gerar métricas a partir de logs.
- **Isolamento em loopback:** Todas as portas (`3000` e `3100`) ficam vinculadas exclusivamente a `127.0.0.1`.

---

## 2. Pré-requisitos e isolamento no WSL2

| Componente | Especificação Mínima | Observação |
|---|---|---|
| **Sistema Host** | Windows 10/11 Enterprise com WSL2 | Ubuntu 22.04/24.04 atualizado no WSL2. |
| **Container Engine** | Docker Desktop ou Docker Engine no WSL2 | Acesso somente leitura a `/var/run/docker.sock` para coleta de logs. |
| **Imagens Oficiais** | `grafana/loki`, `timberio/vector` e `grafana/grafana` | Portas vinculadas a `127.0.0.1`. |

---

## 3. Subindo o pipeline com Docker Compose

Crie um diretório dedicado para o laboratório e defina o arquivo de configuração do Vector (`vector.toml`), que lê logs de contêineres Docker locais, adiciona o rótulo `env = "lab"` e envia para o Loki:

```bash
mkdir -p ~/lab-logs && cd ~/lab-logs
```

Crie `vector.toml`:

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

Crie o arquivo `compose.yml` vinculando Grafana e Loki apenas em `127.0.0.1`:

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
      - GF_SECURITY_ADMIN_PASSWORD=TROQUE-POR-SENHA-FORTE
      - GF_USERS_ALLOW_SIGN_UP=false
    volumes:
      - grafana_data:/var/lib/grafana
    depends_on:
      - loki

volumes:
  loki_data:
  grafana_data:
```

Inicie o ambiente e valide os contêineres:

```bash
docker compose up -d
curl -s http://127.0.0.1:3100/ready
```

---

## 4. Consultando eventos com LogQL no Grafana

Acesse `http://127.0.0.1:3000`, adicione **Loki** (`http://loki:3100`) como *Data Source* em `Connections > Data sources`, e abra a aba **Explore**.

Exemplos práticos de consultas **LogQL** para triagem de segurança no laboratório:

```logql
{source="docker"} |= "401" or "Unauthorized"
```

Para contar ocorrências de falhas de autenticação por contêiner em janelas de 5 minutos:

```logql
sum by (container) (count_over_time({source="docker"} |~ "(?i)(failed|invalid|denied|403)" [5m]))
```

---

## 5. Boas práticas de operação e privacidade

| Controle | Recomendação Prática | Benefício |
|---|---|---|
| **Cardinalidade de Labels** | Nunca use `IP`, `UserID` ou `RequestID` como *label* no Loki; mantenha-os dentro do corpo JSON. | Evita explosão de índice e degradação de memória. |
| **Sanitização de PII** | Use `del(.parsed.password)` ou `redact` no Vector antes de gravar no Loki. | Previne armazenamento acidental de *secrets* ou tokens em logs. |
| **Retenção Local** | Configure `retention_period: 168h` (7 dias) no Loki em ambiente de laboratório. | Controla o uso de disco no arquivo `ext4.vhdx` do WSL2. |
| **Socket Somente Leitura** | Monte `/var/run/docker.sock` sempre com `:ro` no Vector. | Reduz superfície de risco no contêiner coletor. |

---

## 6. Mapeamento de Controles e Referências

- **Grafana Loki Docs:** [Grafana Loki & LogQL Documentation](https://grafana.com/docs/loki/latest/)
- **Vector Docs:** [Vector Remap Language (VRL) & Loki Sink](https://vector.dev/docs/)
- **Microsoft Learn (WSL2):** [Documentação oficial do Windows Subsystem for Linux](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST CSF 2.0 (`DE.CM-06` / `DE.AE-02`):** Coleta centralizada e análise contínua de logs de eventos.
- **CIS Controls v8 (`8.2` / `8.9`):** Coleta e centralização de logs de auditoria com retenção definida.

