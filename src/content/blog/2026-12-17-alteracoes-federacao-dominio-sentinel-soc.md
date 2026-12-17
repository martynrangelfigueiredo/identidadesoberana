---
title: "Alterações de federação e domínio no Microsoft Security: investigação com Entra ID e Sentinel"
description: "Playbook de Microsoft Security para analistas de SOC investigarem mudanças de federação SAML e domínios no Entra ID usando Microsoft Sentinel e KQL."
date: 2026-12-17
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, saml, iam, kql, soc, dfir]
nivel: Avançado
draft: false
---

> **TL;DR:** Modificar configurações de federação de domínio no Microsoft Entra ID (como alterar `IssuerUri`, `PassiveLogOnUri` ou o certificado de assinatura SAML) permite forjar asserções de identidade para qualquer usuário do domínio, inclusive contornando MFA. Este playbook mostra como investigar esses eventos no ecossistema **Microsoft Security** com Microsoft Sentinel, KQL (`AuditLogs` e `SigninLogs`), ITSM e contenção no Entra ID.

---

## 1. O que significa este incidente?

No ecossistema **Microsoft Security**, o Microsoft Sentinel monitora a tabela `AuditLogs` em busca de operações da categoria `DirectoryManagement` relacionadas a domínios e federação, como `Set domain authentication`, `Set federation settings on domain`, `Add domain to company` ou `Verify domain`.

Conforme descrito no [catálogo de detecções padrão do Microsoft Sentinel no Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) e na [documentação oficial de federação SAML no Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-saml-idp), um invasor que obtém privilégio de `Global Administrator` ou `Domain Name Administrator` pode redirecionar a confiança do domínio para um provedor de identidade sob seu controle (`MITRE ATT&CK T1484.002`), obtendo persistência silenciosa em todo o tenant.

### Cenários benignos vs. cenários maliciosos

| Cenário | Indicadores Comuns | Classificação |
|---|---|---|
| **Renovação programada de certificado AD FS / IdP** | Evento `Set federation settings on domain` dentro de janela de manutenção, iniciado por conta de automação/IAM conhecida com ticket aprovado. | Falso Positivo (Benigno) |
| **Migração planejada de Federated para Managed (Cloud Auth)** | Mudança de `Federated` para `Managed` acompanhada de GMUD formal de desativação do AD FS legado. | Falso Positivo (Benigno) |
| **Inclusão de novo domínio ou troca de `IssuerUri` sem GMUD** | Novo `PassiveLogOnUri` apontando para infraestrutura externa desconhecida ou VPS fora do domínio corporativo. | Verdadeiro Positivo Crítico (`T1484.002`) |
| **Alteração feita por *Service Principal* ou conta comprometida** | Ação iniciada fora do expediente a partir de IP anômalo logo após alerta de viagem impossível ou consentimento OAuth suspeito. | Verdadeiro Positivo Crítico |

---

## 2. Dica de KQL: rastreando mudanças de federação e domínio na AuditLogs

Ao assumir o incidente no Microsoft Sentinel, a consulta abaixo projeta algumas colunas da tabela `AuditLogs` para mostrar qual operação de domínio/federação ocorreu, quem iniciou a alteração e os valores antigos e novos das propriedades modificadas.

```kql
let Lookback = 7d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where OperationName has_any ("domain", "federation")
| mv-expand Target = TargetResources
| mv-expand ModProp = Target.modifiedProperties
| extend InitiatorUPN = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatorApp = tostring(InitiatedBy.app.displayName)
| extend SourceIP = tostring(InitiatedBy.user.ipAddress)
| extend DomainTarget = tostring(Target.displayName)
| extend PropName = tostring(ModProp.displayName)
| extend OldValue = tostring(ModProp.oldValue)
| extend NewValue = tostring(ModProp.newValue)
| project
    TimeGenerated,
    OperationName,
    Result,
    ResultReason,
    InitiatorUPN,
    InitiatorApp,
    SourceIP,
    DomainTarget,
    PropName,
    OldValue,
    NewValue,
    CorrelationId
| order by TimeGenerated desc
```

---

## 3. Roteiro de Investigação: as 5 perguntas obrigatórias

### 1. O que foi feito?
Inspecione `OldValue` e `NewValue` na `AuditLogs`:
- Houve troca de `AuthenticationType` (`Managed` para `Federated`), alteração de `TokenSigningCertificate`, `PassiveLogOnUri` ou `IssuerUri`?
- Foi adicionado um novo domínio personalizado ao tenant?
- Guarde o `CorrelationId` e o nome exato do domínio afetado (`DomainTarget`).

### 2. Quem fez?
Verifique `InitiatorUPN`, `InitiatorApp` e `SourceIP`:
- A alteração foi feita por um engenheiro de IAM sênior ou por um *Service Principal* de provisionamento (como Microsoft Entra Connect)?
- Consulte os logs recentes do iniciador na `SigninLogs` (ou `AADServicePrincipalSignInLogs` se for app) para confirmar se a origem é corporativa e se houve MFA válido.

### 3. Poderia ter feito?
Confirme os papéis atribuídos à conta iniciadora:
- Somente `Global Administrator` e `Domain Name Administrator` possuem permissão para alterar configurações de domínio e federação no Entra ID.
- A elevação ocorreu via PIM com aprovação registrada ou a conta possuía atribuição permanente?

### 4. Há chamado formal/ticket?
Alterações de federação afetam o logon de toda a organização e exigem rastreabilidade estrita em **ITSM** (ServiceNow, Jira Service Management, Freshservice ou Zendesk):
- Existe uma GMUD aprovada para renovação de certificado SAML, migração de IdP ou inclusão de domínio subsidiário?
- Confira se o `NewValue` corresponde exatamente ao endpoint e certificado documentados no ticket.

### 5. A sessão foi legítima?
Valide a sessão de origem do administrador ou do aplicativo:
- O logon administrativo veio de uma estação gerenciada (`IsCompliant == true`) com MFA resistente a phishing (*Passkey* / FIDO2)?
- Se não houver GMUD e a URL de federação apontar para domínio desconhecido, trate como incidente de severidade máxima.

---

## 4. Onde investigar no portal

Para revisar domínios, provedores de identidade e histórico no Microsoft Entra admin center (`entra.microsoft.com`):

1. **Verificar domínios personalizados e tipo de autenticação:**
   - Navegue até: `Identity > Settings > Domain names`.
   - Confira a coluna `Authentication` (`Managed` vs `Federated`) de todos os domínios listados e verifique se há domínios desconhecidos.
2. **Inspecionar provedores externos e federação SAML/WS-Fed:**
   - Navegue até: `Identity > External Identities > All identity providers`.
   - Valide os endpoints (`PassiveLogOnUri`, `IssuerUri`) e certificados cadastrados.
3. **Auditar logs completos do diretório:**
   - Navegue até: `Identity > Monitoring & health > Audit logs` filtrando `Category = DirectoryManagement`.

---

## 5. Procedimento de Resposta, Contenção e Auditoria Pós-Incidente

Se a alteração de federação ou domínio for confirmada como não autorizada:

1. **Reverter imediatamente a configuração de federação/domínio:**
   - Restaure os parâmetros legítimos do IdP corporativo ou converta temporariamente o domínio comprometido para `Managed` (via Microsoft Graph / PowerShell com conta de emergência *Break-Glass* limpa) para invalidar o IdP malicioso.
2. **Conter a identidade iniciadora e revisar todo o tenant:**
   - Execute **Revoke sessions** na conta iniciadora, redefina credenciais, remova *Client Secrets* suspeitos de *Service Principals* e audite o papel `Global Administrator`.
3. **Auditar autenticações recentes no domínio afetado:**
   - Execute a consulta abaixo na `SigninLogs` para identificar quais usuários autenticaram via federação nas últimas 48 horas e verificar possíveis sessões forjadas.

```kql
let Lookback = 48h;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where AuthenticationRequirement == "singleFactorAuthentication"
    or NetworkLocationDetails has "federated"
    or TokenIssuerType != "AzureAD"
| extend Country = tostring(LocationDetails.countryOrRegion)
| extend City = tostring(LocationDetails.city)
| project
    TimeGenerated,
    UserPrincipalName,
    AppDisplayName,
    TokenIssuerType,
    ResultType,
    ConditionalAccessStatus,
    IPAddress,
    Country,
    City,
    CorrelationId
| order by TimeGenerated desc
```

---

## 6. Mapeamento de Controles e Conformidade

| Framework / Norma | Controle Relacionado | Aplicação Prática |
|---|---|---|
| **MITRE ATT&CK** | `T1484.002` (Domain Trust Modification) | Detecção de sequestro de federação SAML e backdoor de domínio. |
| **NIST CSF 2.0** | `PR.AA-05` (Menor privilégio), `DE.CM-03` (Monitoramento de identidade) | Restrição de papéis de domínio e alerta imediato no Sentinel. |
| **CIS Controls v8** | `5.4` / `6.8` (Contas administrativas e RBAC) | Exigência de PIM + aprovação para `Domain Name Administrator`. |
| **ISO/IEC 27001:2022** | `A.8.5` (Autenticação segura), `A.8.32` (Gestão de mudanças) | Controle formal de alterações em provedores de identidade federados. |
| **LGPD** | Art. 46 (Medidas técnicas de segurança) | Proteção da cadeia de confiança de autenticação contra acesso indevido. |
