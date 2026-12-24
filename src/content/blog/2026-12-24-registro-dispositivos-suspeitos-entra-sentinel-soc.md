---
title: "Registro de novos dispositivos no Microsoft Security: investigação com Entra ID e Sentinel"
description: "Playbook de Microsoft Security para analistas de SOC investigarem registros suspeitos de dispositivos e emissão de PRT no Entra ID usando Microsoft Sentinel e KQL."
date: 2026-12-24
categoria: SOC
tags: [microsoft-security, microsoft-sentinel, entra-id, device-management, kql, soc, dfir]
nivel: Intermediário
draft: false
---

> **TL;DR:** Quando um invasor consegue registrar um dispositivo próprio no Microsoft Entra ID (BYOD ou *Entra Joined*), ele pode obter um *Primary Refresh Token* (PRT) persistente e contornar restrições baseadas em dispositivo. Este playbook mostra como investigar registros de dispositivos no ecossistema **Microsoft Security** com Microsoft Sentinel, KQL (`AuditLogs` e `SigninLogs`), ITSM e contenção no Entra ID.

---

## 1. O que significa este incidente?

No ecossistema **Microsoft Security**, o Microsoft Sentinel monitora a tabela `AuditLogs` em busca de eventos da categoria `Device` e `DirectoryManagement` como `Add registered device`, `Add device` ou `Update device`, identificando quando novos endpoints passam a ser reconhecidos pelo diretório.

Conforme descrito no [catálogo de detecções padrão do Microsoft Sentinel no Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-built-in) e na [documentação oficial de gerenciamento de dispositivos no Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/devices/manage-stale-devices), se políticas de Conditional Access exigem apenas dispositivo registrado (sem exigir conformidade via Intune / MDM) ou permitem ingresso irrestrito de dispositivos, um atacante pode registrar uma VM própria (`MITRE ATT&CK T1098` / `T1550`) para manter acesso contínuo.

### Cenários benignos vs. cenários maliciosos

| Cenário | Indicadores Comuns | Classificação |
|---|---|---|
| **Provisionamento corporativo via Autopilot / Intune** | Registro iniciado a partir da rede corporativa ou fluxo MDM homologado, dispositivo marcado como `Managed` / `Compliant`. | Falso Positivo (Benigno) |
| **Troca de celular corporativo / BYOD autorizado** | Registro único de aparelho iOS/Android em horário comercial pelo IP habitual do colaborador com MFA válido. | Falso Positivo (Benigno) |
| **Múltiplos dispositivos registrados pelo mesmo usuário** | Usuário comum registra 3+ máquinas Linux/Windows em poucos minutos usando IPs de VPS ou VPN anônima. | Verdadeiro Positivo Crítico (`T1098`) |
| **Registro logo após logon anômalo ou *phishing* AitM** | Dispositivo pessoal não gerenciado cadastrado minutos depois de uma detecção de viagem impossível ou *token replay*. | Verdadeiro Positivo Crítico |

---

## 2. Dica de KQL: rastreando registros de dispositivos na AuditLogs

Ao assumir o incidente no Microsoft Sentinel, a consulta abaixo projeta algumas colunas da tabela `AuditLogs` para mostrar qual usuário registrou o dispositivo, o nome/identificador do equipamento, o IP de origem e o `CorrelationId`.

```kql
let Lookback = 7d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where OperationName in ("Add registered device", "Add device", "Update device")
| mv-expand Target = TargetResources
| mv-expand ModProp = Target.modifiedProperties
| extend InitiatorUPN = tostring(InitiatedBy.user.userPrincipalName)
| extend SourceIP = tostring(InitiatedBy.user.ipAddress)
| extend DeviceName = tostring(Target.displayName)
| extend DeviceId = tostring(Target.id)
| extend PropName = tostring(ModProp.displayName)
| extend NewValue = tostring(ModProp.newValue)
| project
    TimeGenerated,
    OperationName,
    Result,
    ResultReason,
    InitiatorUPN,
    SourceIP,
    DeviceName,
    DeviceId,
    PropName,
    NewValue,
    CorrelationId
| order by TimeGenerated desc
```

---

## 3. Roteiro de Investigação: as 5 perguntas obrigatórias

### 1. O que foi feito?
Verifique na `AuditLogs` qual tipo de objeto foi criado:
- O evento foi `Add registered device` (registro BYOD/Workplace Join) ou `Add device` (Entra Joined / Hybrid)?
- Qual o sistema operacional e o `DeviceName` exibidos em `NewValue`?
- Guarde o `DeviceId` e o `CorrelationId` para rastrear todos os logons associados a esse aparelho.

### 2. Quem fez?
Analise `InitiatorUPN` e `SourceIP`:
- O usuário afetado pertence a grupo de alto privilégio ou área financeira/engenharia?
- O `SourceIP` pertence a um provedor de nuvem (VPS) ou rede incompatível com a localidade do colaborador?
- Verifique quantos dispositivos ativos esse usuário já possui no Entra ID (o limite padrão do tenant permite dezenas de registros se não for restringido!).

### 3. Poderia ter feito?
Avalie as configurações de governança de dispositivos no tenant:
- Em **Device settings**, qualquer usuário pode ingressar dispositivos no Microsoft Entra (`Users may join devices to Microsoft Entra = All`), ou isso é restrito ao time de TI?
- O registro de dispositivos exige MFA (`Require Multifactor Authentication to register or join devices`)?

### 4. Há chamado formal/ticket?
Cruze o `InitiatorUPN` e o `DeviceName` com sua ferramenta de **ITSM** (ServiceNow, Jira Service Management, Freshservice ou Zendesk):
- Há algum chamado de entrega de notebook novo, substituição de aparelho ou onboarding de colaborador?
- O número de série / hostname coincide com o inventário do Intune ou do patrimônio?

### 5. A sessão foi legítima?
Verifique na `SigninLogs` a sessão que antecedeu o registro do dispositivo:
- O logon anterior ao registro usou dispositivo já gerenciado (`IsCompliant == true`) e MFA resistente a phishing, ou veio de navegador desconhecido sem conformidade?

---

## 4. Onde investigar no portal

Para inspecionar o dispositivo suspeito e as regras globais no Microsoft Entra admin center (`entra.microsoft.com`):

1. **Inspecionar detalhes do dispositivo:**
   - Navegue até: `Identity > Devices > All devices`.
   - Pesquise pelo `DeviceName` ou `DeviceId` para conferir `Join type`, `OS`, `MDM` (se é gerenciado pelo Intune ou `None`), `Compliant` e `Registered` timestamp.
2. **Revisar dispositivos vinculados ao usuário:**
   - Navegue até: `Identity > Users > All users > [Usuário] > Devices`.
   - Verifique se há aparelhos duplicados ou sistemas operacionais incomuns para o perfil do usuário.
3. **Auditar configurações de Device Settings:**
   - Navegue até: `Identity > Devices > Device settings`.
   - Valide **Users may join devices**, **Maximum number of devices per user** e **Require MFA to register or join devices**.

---

## 5. Procedimento de Resposta, Contenção e Auditoria Pós-Incidente

Se o registro do dispositivo for confirmado como não autorizado:

1. **Desabilitar e excluir o dispositivo no Entra ID:**
   - Em `Identity > Devices > All devices > [Dispositivo]`, clique em **Disable** imediatamente (e depois **Delete** após preservar as evidências). Isso invalida o *Primary Refresh Token* (PRT) emitido para aquele hardware.
2. **Conter a conta do usuário:**
   - Execute **Revoke sessions** na conta do usuário, redefina a senha e audite métodos de MFA cadastrados.
3. **Auditar todos os logons realizados a partir do `DeviceId` suspeito:**
   - Execute a consulta abaixo na `SigninLogs` substituindo o `DeviceId` encontrado na `AuditLogs` para mapear quais aplicações foram acessadas pelo dispositivo invasor.

```kql
let SuspectDeviceId = "00000000-0000-0000-0000-000000000000";
let Lookback = 7d;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where tostring(DeviceDetail.deviceId) == SuspectDeviceId
| extend Country = tostring(LocationDetails.countryOrRegion)
| extend City = tostring(LocationDetails.city)
| project
    TimeGenerated,
    UserPrincipalName,
    AppDisplayName,
    ResourceDisplayName,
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
| **MITRE ATT&CK** | `T1098` (Account Manipulation), `T1550` (Use Alternate Auth Material) | Detecção de cadastro de dispositivos não autorizados para persistência via PRT. |
| **NIST CSF 2.0** | `PR.AA-03` (Controle de acesso), `DE.CM-03` (Monitoramento de identidade) | Restrição de Device Join e alerta contínuo na `AuditLogs`. |
| **CIS Controls v8** | `1.1` (Inventário de ativos) / `6.5` (MFA em registros) | Bloqueio de dispositivos não gerenciados e exigência de MFA no registro. |
| **ISO/IEC 27001:2022** | `A.8.1` (Dispositivos de usuário final), `A.8.5` (Autenticação segura) | Garantia de que apenas endpoints homologados acessem apps corporativos. |
| **LGPD** | Art. 46 (Medidas técnicas de segurança) | Prevenção contra acesso persistente de hardware pessoal/externo a dados corporativos. |
