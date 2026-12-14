---
title: "Falco em Docker e WSL2: detecção de comportamento anômalo em runtime"
description: "Guia prático para implantar o Falco localmente em Docker e WSL2 (Windows Enterprise) e detectar execução de shell, leitura de secrets e anomalias em contêineres."
date: 2026-12-14
categoria: SOC
tags: [falco, cncf, runtime-security, docker, wsl2, threat-hunting, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Ferramentas de varredura estática como o Trivy auditam imagens antes da execução, mas não enxergam o que acontece depois que o contêiner sobe. Este guia mostra como executar o **Falco** (projeto graduado da CNCF) em laboratório local no Docker e WSL2 para gerar alertas em tempo real diante de shells interativos, leitura de arquivos sensíveis e alterações inesperadas em contêineres.

---

## 1. Por que monitorar o runtime de contêineres localmente?

Mesmo imagens sem CVEs conhecidas podem sofrer comprometimento em tempo de execução por falhas de aplicação, exposição de portas ou abuso de credenciais. Em ambientes Docker e WSL2 no Windows Enterprise, monitorar chamadas de sistema (*syscalls*) e eventos do container engine fecha a lacuna entre prevenção e detecção.

O **Falco** (*open-source*, Linux Foundation / CNCF) atua como sensor de *runtime security*:
- **Detecção baseada em regras YAML:** Regras prontas para identificar `Terminal shell in container`, escrita em `/etc` ou `/usr/bin`, leitura de arquivos de credenciais e conexões suspeitas.
- **Saída estruturada em JSON:** Facilita o envio direto de alertas para Vector, Grafana Loki, Wazuh ou Shuffle via arquivo ou HTTP webhook local.
- **Execução 100% local:** Todos os eventos e regras permanecem dentro do laboratório no WSL2 sem envio de telemetria externa.

---

## 2. Pré-requisitos e isolamento no WSL2

| Componente | Especificação Mínima | Observação |
|---|---|---|
| **Sistema Host** | Windows 10/11 Enterprise com WSL2 | Kernel WSL2 atualizado (`wsl --update`) com Ubuntu 22.04/24.04. |
| **Container Engine** | Docker Desktop ou Docker Engine no WSL2 | Suporte a driver `modern_ebpf` ou captura de eventos Docker. |
| **Imagem Oficial** | `falcosecurity/falco:latest` | Execução local com saída em JSON no diretório do laboratório. |

---

## 3. Subindo o Falco com Docker Compose no WSL2

Crie um diretório dedicado para o laboratório e defina uma regra personalizada simples (`custom_rules.yaml`) além do conjunto padrão do Falco:

```bash
mkdir -p ~/lab-falco/rules && cd ~/lab-falco
```

Crie `rules/custom_rules.yaml` para alertar quando um contêiner executar ferramentas comuns de reconhecimento ou transferência (`curl`, `wget`, `nc`):

```yaml
- rule: Lab Outbound Recon Tool in Container
  desc: Detecta execucao de curl, wget ou nc dentro de um conteiner de laboratorio
  condition: >
    spawned_process and container and
    proc.name in (curl, wget, nc, ncat)
  output: >
    Ferramenta de rede executada em conteiner
    (user=%user.name command=%proc.cmdline container=%container.name image=%container.image.repository)
  priority: WARNING
  tags: [container, mitre_discovery]
```

Crie o arquivo `compose.yml` com saída em JSON para inspeção rápida ou integração com o pipeline Vector/Loki:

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

Inicie o serviço e acompanhe os logs em tempo real:

```bash
docker compose up -d
docker compose logs -f falco
```

> **Nota sobre o kernel no WSL2:** Em versões antigas do WSL2 sem suporte ao `modern_ebpf`, confirme se `wsl --version` está atualizado no Windows Enterprise. Caso o driver eBPF encontre restrição no ambiente corporativo, teste em VM Linux local com kernel padrão mantendo o mesmo arquivo `compose.yml`.

---

## 4. Simulando um evento suspeito no laboratório

Para validar que o sensor está capturando eventos de *runtime*, inicie um contêiner de teste efêmero e abra um shell interativo ou execute `wget`:

```bash
docker run --rm -it alpine:3.20 sh -c "wget -qO- http://127.0.0.1:1 || true"
```

Nos logs do `lab-falco`, o evento aparecerá estruturado em JSON com os campos `rule`, `priority`, `output_fields.container.name`, `output_fields.proc.cmdline` e `output_fields.user.name` — pronto para correlação no SIEM.

---

## 5. Boas práticas para regras e redução de falsos positivos

| Controle | Recomendação Prática | Benefício |
|---|---|---|
| **Exceções específicas por imagem** | Use `append: true` nas regras padrão filtrando por `container.image.repository` em vez de desabilitar a regra inteira. | Preserva cobertura contra ataques mantendo o ruído baixo. |
| **Integração com SIEM local** | Direcione os logs JSON do Falco para o Vector/Loki ou Wazuh usando `file_output` ou `http_output` em loopback. | Centraliza alertas de *runtime* junto aos logs de identidade. |
| **Imutabilidade de contêineres** | Combine o monitoramento do Falco com `read_only: true` e `cap_drop: ["ALL"]` nos serviços do laboratório. | Bloqueia escrita em disco mesmo antes de gerar alerta. |
| **Higiene de *secrets*** | Nunca armazene *secrets* em variáveis de ambiente visíveis em `/proc`; prefira volumes montados em memória (`tmpfs`). | Reduz impacto caso um processo seja inspecionado em runtime. |

---

## 6. Mapeamento de Controles e Referências

- **Falco Official Docs:** [Falco Rules & Modern eBPF Engine](https://falco.org/docs/)
- **Microsoft Learn (WSL2):** [Documentação oficial do Windows Subsystem for Linux](https://learn.microsoft.com/en-us/windows/wsl/)
- **MITRE ATT&CK Containers:** `T1609` (Container Administration Command), `T1611` (Escape to Host)
- **NIST CSF 2.0 (`DE.CM-09`):** Monitoramento contínuo de computação e serviços em tempo de execução.
- **CIS Docker Benchmark:** Auditoria de processos, capacidades e privilégios em contêineres.

