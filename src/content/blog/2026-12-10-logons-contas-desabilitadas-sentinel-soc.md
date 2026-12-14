---
title: "Tentativas de logon em contas desabilitadas no Microsoft Security: triagem com Entra ID e Sentinel"
description: "Playbook de Microsoft Security para analistas de SOC investigarem IPs tentando autenticar em contas desabilitadas no Entra ID usando Microsoft Sentinel e KQL."
date: 2026-12-10
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, threat-hunting, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR:** Contas de ex-colaboradores desabilitadas no Microsoft Entra ID funcionam como sensores passivos de alta fidelidade. Quando um mesmo IP acumula erros `50057` (*User account is disabled*) em múltiplas contas, há forte indício de *credential stuffing* ou *password spray* usando listas antigas. Este playbook mostra como investigar esse evento no ecossistema **Microsoft Security** com Microsoft Sentinel, KQL (`SigninLogs`), ITSM e contenção no Entra ID.

---

## 1. O que significa este incidente?

No ecossistema **Microsoft Security**, o Microsoft Sentinel monitora a tabela `SigninLogs` em busca de endereços IP que geram múltiplas falhas com o código `ResultType == "50057"` (conta de usuário desabilitada no diretório) em um curto intervalo de tempo.

Conforme descrito no [catálogo de detecções padrão do Microsoft Sentinel no Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) e na [referência oficial de códigos de erro do Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes), usuários legítimos raramente tentam autenticar repetidamente em dezenas de contas desligadas. Esse padrão costuma indicar varredura automatizada com base vazada (`MITRE ATT&CK T1110.004` *Credential Stuffing* / `T1110.003` *Password Spraying*).

### Cenários benignos vs. cenários maliciosos

| Cenário | Indicadores Comuns | Classificação |
|---|---|---|
| **Dispositivo ou script legado de ex-colaborador** | Apenas 1 conta desabilitada gerando `50057` repetido a partir de IP corporativo/VPN ou dispositivo antigo em cache. | Falso Positivo (Benigno — limpar credencial em cache) |
| **Serviço de terceiros tentando sincronizar conta encerrada** | Aplicação SaaS homologada consultando conta específica desligada recentemente, com IP de fornecedor conhecido. | Falso Positivo (Benigno — ajustar ciclo JML) |
| **Varredura de múltiplos UPNs desabilitados por IP externo** | Mesmo `IPAddress` (VPS, VPN comercial ou proxy) atingindo 3+ contas distintas com `ResultType == "50057"`. | Verdadeiro Positivo (`T1110.003` / `T1110.004`) |
| **IP que atingiu contas desabilitadas e acertou conta ativa** | Mesmo `IPAddress` apresenta `50057` em ex-funcionários e `0` ou `50076` (MFA exigido) em colaborador ativo. | Verdadeiro Positivo Crítico (Credencial válida em risco) |

---

## 2. Dica de KQL: correlacionando IPs que atingem contas desabilitadas na SigninLogs

Ao assumir o incidente no Microsoft Sentinel, a consulta abaixo projeta algumas colunas da tabela `SigninLogs` agrupando por `IPAddress` para mostrar quantas contas distintas receberam erro `50057`, os aplicativos visados e os UPNs atingidos.

```kql
let Lookback = 24h;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where ResultType == "50057"
| extend Country = tostring(LocationDetails.countryOrRegion)
| extend City = tostring(LocationDetails.city)
| summarize
    AttemptCount = count(),
    DistinctAccounts = dcount(UserPrincipalName),
    TargetedUsers = make_set(UserPrincipalName, 20),
    AppsTargeted = make_set(AppDisplayName, 10),
    Countries = make_set(Country, 5),
    Cities = make_set(City, 5),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by IPAddress
| where DistinctAccounts >= 2 or AttemptCount >= 5
| order by DistinctAccounts desc, AttemptCount desc
```

---

## 3. Roteiro de Investigação: as 5 perguntas obrigatórias

### 1. O que foi feito?
Verifique se o endereço `IPAddress` disparou apenas erros `50057` ou se também tentou outras contas com resultados diferentes:
- Houve logons com `ResultType == "0"` (sucesso) ou `50076` (MFA pendente — significa que a senha estava correta!) vindos do mesmo IP?
- Qual protocolo ou cliente (`ClientAppUsed` / `UserAgent`) foi usado (ex.: navegador moderno, `python-requests`, ou protocolos legados)?

### 2. Quem fez?
Avalie a infraestrutura de origem do `IPAddress`:
- O IP pertence a um provedor de nuvem/VPS, saída de VPN anônima ou bloco residencial atípico?
- O padrão de `UserAgent` e o intervalo entre tentativas indicam automação em lote?

### 3. Poderia ter feito?
Confirme o estado das contas afetadas e das defesas de borda:
- Todas as contas de ex-colaboradores estão com `AccountEnabled == false` e sessões revogadas no processo de *Leaver* (JML)?
- O tenant possui *Microsoft Entra Password Protection* e *Smart Lockout* ativos para frear campanhas automatizadas?

### 4. Há chamado formal/ticket?
Antes de encerrar um caso envolvendo apenas 1 conta, cruze com sua plataforma de **ITSM** (ServiceNow, Jira Service Management, Freshservice ou Zendesk):
- Existe chamado recente de desligamento (offboarding) daquela pessoa com algum equipamento corporativo ainda pendente de recolhimento ou aplicativo usando credencial em cache?
- Para múltiplos UPNs desabilitados atingidos pelo mesmo IP externo, não há justificativa legítima de negócio.

### 5. A sessão foi legítima?
Verifique se qualquer conta ativa tocada pelo mesmo IP teve sessão iniciada:
- Se o IP obteve `ResultType == "0"` em qualquer conta ativa, a senha e possivelmente o token dessa conta estão comprometidos.

---

## 4. Onde investigar no portal

Para inspecionar os detalhes no Microsoft Entra admin center (`entra.microsoft.com`):

1. **Filtrar falhas por código de erro nos logs de entrada:**
   - Navegue até: `Identity > Monitoring & health > Sign-in logs`.
   - Adicione o filtro `Sign-in error code` = `50057` e, depois de identificar o IP suspeito, remova o filtro de erro e filtre apenas pelo `IP address` para enxergar todas as tentativas (incluindo sucessos!).
2. **Revisar status das contas desabilitadas:**
   - Navegue até: `Identity > Users > All users` e confirme se `Account enabled` está `No` e se não há tokens ativos pendentes.
3. **Conferir proteção contra força bruta e risco:**
   - Navegue até: `Protection > Identity Protection > Risky users` e `Risk detections` para checar se o mesmo IP gerou detecções de *Password Spray*.

---

## 5. Procedimento de Resposta, Contenção e Auditoria Pós-Incidente

Se o mesmo IP atingiu contas ativas ou obteve sucesso em qualquer autenticação:

1. **Verificar imediatamente se o IP obteve sucesso ou acertou senhas em contas ativas:**
   - Execute a consulta abaixo na `SigninLogs` substituindo o IP suspeito para listar **todos** os resultados (`0`, `50076`, `50126`, `50057`) daquela origem nas últimas 48 horas.

```kql
let SuspectIP = "198.51.100.42";
let Lookback = 48h;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where IPAddress == SuspectIP
| project
    TimeGenerated,
    UserPrincipalName,
    AppDisplayName,
    ClientAppUsed,
    ResultType,
    ResultDescription,
    ConditionalAccessStatus,
    AuthenticationRequirement,
    UserAgent,
    CorrelationId
| order by TimeGenerated desc
```

2. **Conter contas ativas com senha acertada (`0` ou `50076`):**
   - Execute **Revoke sessions** imediatamente no Entra ID, force troca de senha e valide métodos de MFA cadastrados.
3. **Bloquear o IP ofensivo (Named Locations / Conditional Access):**
   - Adicione o `IPAddress` ou bloco malicioso em uma *Named Location* marcada como bloqueada em política de Conditional Access, caso seja infraestrutura puramente de ataque (VPS/proxy anônimo).

---

## 6. Mapeamento de Controles e Conformidade

| Framework / Norma | Controle Relacionado | Aplicação Prática |
|---|---|---|
| **MITRE ATT&CK** | `T1110.003` (Password Spraying), `T1110.004` (Credential Stuffing) | Uso de contas desabilitadas como detecção precoce de varreduras. |
| **NIST CSF 2.0** | `DE.CM-03` (Monitoramento de identidade), `RS.AN-03` (Análise de incidentes) | Correlação entre falhas `50057` e acessos bem-sucedidos pelo mesmo IP. |
| **CIS Controls v8** | `5.3` (Desativação de contas) / `8.5` (Logs detalhados) | Desligamento efetivo no ciclo JML e retenção de `SigninLogs`. |
| **ISO/IEC 27001:2022** | `A.5.18` (Direitos de acesso), `A.8.16` (Monitoramento de atividades) | Auditoria de tentativas de acesso contra identidades inativas. |
| **LGPD** | Art. 46 (Medidas técnicas de segurança) | Prevenção contra invasão por reutilização de credenciais vazadas. |

