---
title: "Uso de contas de emergência no Microsoft Security: guia de investigação com Entra ID e Sentinel"
description: "Playbook de Microsoft Security para analistas de SOC investigarem logons ou alterações em contas de acesso de emergência no Entra ID usando Microsoft Sentinel e KQL."
date: 2026-12-03
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, pam, iam, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR:** Contas de acesso de emergência (*Break-Glass Accounts*) no Microsoft Entra ID possuem o papel `Global Administrator` e frequentemente ficam fora de políticas de Conditional Access para evitar bloqueios totais do tenant. Qualquer logon ou alteração nessas contas exige triagem imediata. Este playbook mostra como investigar esses eventos no ecossistema **Microsoft Security** com Microsoft Sentinel, KQL (`SigninLogs` e `AuditLogs`), ITSM e contenção no Entra ID.

---

## 1. O que significa este incidente?

No ecossistema **Microsoft Security**, o Microsoft Sentinel monitora a tabela `SigninLogs` e a `AuditLogs` em busca de qualquer atividade envolvendo contas de emergência designadas pelo time de IAM (contas locais `*.onmicrosoft.com` dedicadas a cenários de indisponibilidade crítica de federação ou MFA).

Conforme descrito no [catálogo de detecções padrão do Microsoft Sentinel no Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) e na [documentação oficial de contas de acesso de emergência no Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access), como essas contas detêm privilégio máximo permanente e isenções de políticas, qualquer uso não planejado representa risco extremo de domínio completo do tenant (`MITRE ATT&CK T1078.004` / `T1098`).

### Cenários benignos vs. cenários maliciosos

| Cenário | Indicadores Comuns | Classificação |
|---|---|---|
| **Teste periódico programado de continuidade (DR)** | Janela de mudança aprovada, ticket aberto pelo time de IAM, IP corporativo/PAM conhecido, encerramento imediato da sessão após o teste. | Falso Positivo (Benigno) |
| **Acionamento real durante queda de IdP federado/MFA** | Incidente de disponibilidade aberto (P1/Sev1), uso coordenado pela liderança de TI/Segurança para restaurar acesso. | Falso Positivo (Uso legítimo de crise) |
| **Tentativa de logon externo ou *password spray*** | Múltiplas falhas (`ResultType` 50126 ou 50053) vindas de IPs externos, VPS ou redes desconhecidas contra o UPN da conta de emergência. | Verdadeiro Positivo (Alerta de ataque) |
| **Logon bem-sucedido sem chamado ou fora de janela** | `ResultType == "0"` seguido de alterações em `AuditLogs` (criação de usuário, modificação de Conditional Access ou cadastro de MFA). | Verdadeiro Positivo Crítico (`T1078.004`) |

---

## 2. Dica de KQL: monitorando logons de contas de emergência na SigninLogs

Ao assumir o incidente no Microsoft Sentinel, a consulta abaixo projeta algumas colunas da tabela `SigninLogs` para exibir o status do logon, o código de resultado (`ResultType`), o IP de origem, a localização e o `CorrelationId` das contas de emergência monitoradas.

```kql
let Lookback = 7d;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where UserPrincipalName has "breakglass" or UserPrincipalName has "emergency"
| extend Country = tostring(LocationDetails.countryOrRegion)
| extend City = tostring(LocationDetails.city)
| extend DeviceOS = tostring(DeviceDetail.operatingSystem)
| project
    TimeGenerated,
    UserPrincipalName,
    AppDisplayName,
    ResultType,
    ResultDescription,
    ConditionalAccessStatus,
    AuthenticationRequirement,
    IPAddress,
    Country,
    City,
    DeviceOS,
    UserAgent,
    CorrelationId
| order by TimeGenerated desc
```

---

## 3. Roteiro de Investigação: as 5 perguntas obrigatórias

### 1. O que foi feito?
Verifique na `SigninLogs` se houve apenas tentativa bloqueada/falha ou logon bem-sucedido (`ResultType == "0"`):
- Se `ResultType == "0"`, examine imediatamente a `AuditLogs` para descobrir se houve criação de usuários, adição de papéis privilegiados ou alterações em aplicativos e políticas após o logon.
- Registre o `CorrelationId` e o `UniqueTokenIdentifier`.

### 2. Quem fez?
Como contas de emergência são compartilhadas apenas em cofre físico ou PAM sob custódia estrita:
- Identifique a origem pelo `IPAddress`, `LocationDetails` e `UserAgent`.
- Verifique no sistema de cofre de senhas (PAM/Vault) quem realizou o *check-out* da credencial ou da *Passkey* FIDO2 vinculada à conta.

### 3. Poderia ter feito?
Confirme a postura de proteção da conta de emergência:
- A conta utiliza autenticação forte (como *Passkey* / FIDO2 ou senha longa rotacionada em cofre) em vez de senha simples sem MFA?
- A conta está configurada como usuário nativo do diretório (`*.onmicrosoft.com`) e não federada com provedor externo?

### 4. Há chamado formal/ticket?
Cruze o horário exato do evento com sua plataforma de **ITSM** (ServiceNow, Jira Service Management, Freshservice ou Zendesk):
- Existe uma GMUD de teste periódico de recuperação de desastres aprovada para aquele dia e horário?
- Ou há um incidente crítico (Sev1/P1) em andamento justificando o uso emergencial?

### 5. A sessão foi legítima?
Valide a legitimidade ponta a ponta com o time de IAM e a diretoria responsável pela custódia da conta:
- O IP de origem pertence à estação de administração segura (*PAW*) ou ao *jump host* do cofre PAM autorizado?
- Caso ninguém reconheça o acionamento, trate imediatamente como comprometimento crítico do tenant.

---

## 4. Onde investigar no portal

Para inspecionar o histórico da conta e suas atribuições diretamente no Microsoft Entra admin center (`entra.microsoft.com`):

1. **Verificar histórico de entrada da conta de emergência:**
   - Navegue até: `Identity > Users > All users > [Conta de Emergência] > Sign-in logs`.
   - Revise entradas interativas e não interativas, além dos detalhes de `Authentication Details`.
2. **Auditar alterações realizadas pela conta:**
   - Navegue até: `Identity > Monitoring & health > Audit logs`.
   - Filtre por `Initiated by` informando o UPN da conta de emergência.
3. **Conferir métodos de autenticação e papéis ativos:**
   - Na página do usuário, acesse `Authentication methods` e `Assigned roles` para garantir que nenhum método desconhecido foi adicionado.

---

## 5. Procedimento de Resposta, Contenção e Auditoria Pós-Incidente

Se o uso ou a alteração na conta de emergência for confirmado como não autorizado:

1. **Revogar sessões e rotacionar credenciais imediatamente:**
   - No Microsoft Entra admin center (`Users > [Conta de Emergência]`), execute **Revoke sessions**, bloqueie temporariamente o logon se houver outra conta de emergência segura disponível e realize a rotação completa da senha e das chaves FIDO2 no cofre PAM.
2. **Auditar todas as ações administrativas pós-logon:**
   - Execute a consulta abaixo na `AuditLogs` para listar todas as operações iniciadas pela conta comprometida ou contra ela nas últimas 48 horas.

```kql
let Lookback = 48h;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where tostring(InitiatedBy.user.userPrincipalName) has "breakglass"
    or tostring(TargetResources) has "breakglass"
| project
    TimeGenerated,
    OperationName,
    Category,
    Result,
    ResultReason,
    InitiatedBy,
    TargetResources,
    CorrelationId
| order by TimeGenerated desc
```

3. **Revisar persistência no tenant:**
   - Verifique novos *App Registrations*, *Client Secrets* adicionados a *Service Principals*, novos usuários convidados `#EXT#` e alterações em políticas de Conditional Access durante a janela do incidente.

---

## 6. Mapeamento de Controles e Conformidade

| Framework / Norma | Controle Relacionado | Aplicação Prática |
|---|---|---|
| **MITRE ATT&CK** | `T1078.004` (Cloud Accounts), `T1098` (Account Manipulation) | Monitoramento contínuo e alerta em tempo real de contas com privilégio máximo. |
| **NIST CSF 2.0** | `PR.AA-05` (Menor privilégio), `DE.CM-03` (Monitoramento de identidade) | Custódia controlada de contas de emergência e detecção imediata no Sentinel. |
| **CIS Controls v8** | `5.4` / `6.8` (Restrição de privilégios administrativos) | Separação entre contas diárias e contas de emergência auditadas. |
| **ISO/IEC 27001:2022** | `A.8.2` (Direitos de acesso privilegiado) | Registro formal de uso emergencial com rastreabilidade em ITSM e SIEM. |
| **LGPD** | Art. 46 (Medidas técnicas de segurança) | Proteção da camada administrativa máxima contra acesso não autorizado. |

