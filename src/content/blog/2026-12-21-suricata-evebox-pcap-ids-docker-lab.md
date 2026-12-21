---
title: "Suricata e EveBox em Docker e WSL2: IDS local e análise de PCAP para o SOC"
description: "Guia prático para usar Suricata e EveBox localmente em Docker e WSL2 (Windows Enterprise) na inspeção de arquivos PCAP com regras Emerging Threats Open."
date: 2026-12-21
categoria: SOC
tags: [suricata, evebox, ids, ndr, pcap, docker, wsl2, open-source]
nivel: Intermediário
draft: false
---

> **TL;DR:** Analisar capturas de rede (`.pcap`) suspeitas em ferramentas online pode vazar credenciais, cabeçalhos internos e dados pessoais. Este guia mostra como subir o **Suricata** e o **EveBox** localmente em Docker e WSL2 (Windows Enterprise) para processar arquivos PCAP offline com assinaturas *Emerging Threats Open* e visualizar alertas em `127.0.0.1`.

---

## 1. Por que montar um analisador PCAP com Suricata + EveBox?

Durante investigações de phishing, *beaconing* de C2 ou exfiltração, o analista de SOC frequentemente recebe arquivos `.pcap` ou `.pcapng` coletados de endpoints ou firewalls. Processá-los localmente com **Suricata** (motor IDS/NSM mantido pela OISF) e **EveBox** traz vantagens diretas:

- **Zero exposição de evidências:** Capturas com tokens, cookies ou IPs internos nunca saem da estação de trabalho no WSL2.
- **Saída rica em `eve.json`:** Além de alertas (`alert`), o Suricata extrai metadados de `dns`, `http`, `tls` (SNI e JA3/JA4) e `flow`.
- **Triagem visual rápida com EveBox:** Interface leve em loopback para filtrar alertas por severidade, assinatura e IP sem precisar subir um cluster SIEM completo.
- **Integração direta com outros contêineres:** O mesmo `eve.json` pode ser ingerido depois pelo Vector/Loki ou Wazuh do laboratório.

---

## 2. Pré-requisitos e isolamento no WSL2

| Componente | Especificação Mínima | Observação |
|---|---|---|
| **Sistema Host** | Windows 10/11 Enterprise com WSL2 | Ubuntu 22.04/24.04 atualizado no WSL2. |
| **Container Engine** | Docker Desktop ou Docker Engine no WSL2 | Diretórios locais montados para `pcaps/` e `logs/`. |
| **Imagens Oficiais** | `jasonish/suricata:latest` e `jasonish/evebox:latest` | EveBox vinculado exclusivamente a `127.0.0.1:5636`. |

---

## 3. Configurando Suricata e EveBox no Docker Compose

Crie a estrutura de diretórios do laboratório no WSL2:

```bash
mkdir -p ~/lab-ndr/{pcaps,logs,rules} && cd ~/lab-ndr
```

Crie o arquivo `compose.yml` com o EveBox em modo *oneshot*/servidor apontando para o diretório de logs gerado pelo Suricata:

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

Inicie o EveBox e atualize as regras *Emerging Threats Open* usando um contêiner efêmero do Suricata:

```bash
docker compose up -d evebox
docker run --rm -v ~/lab-ndr/rules:/var/lib/suricata/rules jasonish/suricata:latest suricata-update
```

---

## 4. Processando um arquivo PCAP offline no laboratório

Coloque o arquivo `.pcap` (por exemplo, `captura-suspeita.pcap`) dentro de `~/lab-ndr/pcaps/` e execute o Suricata em modo offline (`-r`) gravando os resultados em `~/lab-ndr/logs/`:

```bash
docker run --rm \
  -v ~/lab-ndr/pcaps:/pcaps:ro \
  -v ~/lab-ndr/logs:/var/log/suricata \
  -v ~/lab-ndr/rules:/var/lib/suricata/rules:ro \
  jasonish/suricata:latest \
  -r /pcaps/captura-suspeita.pcap -l /var/log/suricata
```

Em segundos, abra `http://127.0.0.1:5636` no navegador do Windows. O EveBox carregará os eventos de `eve.json` agrupados por assinatura, permitindo filtrar rapidamente:
- **`event_type: alert`** — Assinaturas disparadas (C2, exploits, User-Agents anômalos).
- **`event_type: tls`** — SNI consultado, versão TLS e certificado apresentado pelo servidor remoto.
- **`event_type: dns`** — Consultas de domínio suspeitas ou túneis DNS.

Também é possível consultar `eve.json` diretamente no terminal WSL2 com `jq`:

```bash
jq -c 'select(.event_type=="alert") | {timestamp, src_ip, dest_ip, alert: .alert.signature, severity: .alert.severity}' ~/lab-ndr/logs/eve.json
```

---

## 5. Boas práticas de operação e privacidade

| Controle | Recomendação Prática | Benefício |
|---|---|---|
| **Isolamento do EveBox** | Mantenha a porta `5636` ligada apenas em `127.0.0.1` e habilite `--authentication` se compartilhar o host. | Evita exposição acidental de metadados da captura na rede local. |
| **Limpeza entre casos** | Limpe `~/lab-ndr/logs/eve.json` e o banco SQLite ao iniciar nova investigação DFIR. | Impede mistura de evidências entre incidentes distintos. |
| **Desabilitar checksum estrito** | Em PCAPs capturados com *TCP offloading*, adicione `-k none` ao comando do Suricata. | Evita descarte silencioso de pacotes válidos durante a análise offline. |
| **Higiene de PII** | Restrinja permissões da pasta `pcaps/` (`chmod 700 ~/lab-ndr/pcaps`) e remova capturas após encerrar o caso. | Protege credenciais, cookies e dados pessoais contidos nos pacotes. |

---

## 6. Mapeamento de Controles e Referências

- **Suricata Official Docs:** [Suricata User Guide & Offline PCAP Processing](https://docs.suricata.io/)
- **EveBox Docs:** [EveBox Server & SQLite Datastore](https://evebox.org/docs/)
- **Microsoft Learn (WSL2):** [Documentação oficial do Windows Subsystem for Linux](https://learn.microsoft.com/en-us/windows/wsl/)
- **NIST CSF 2.0 (`DE.CM-01`):** Monitoramento contínuo de redes e fluxos para detectar eventos anômalos.
- **CIS Controls v8 (`13.3` / `13.6`):** Detecção de intrusão baseada em rede e coleta de logs de fluxo.
