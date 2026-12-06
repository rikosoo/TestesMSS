---
id: d3-news-obsidiantide
day: 3
type: news
source: Portal CiberRadar
title: Alerta: grupo "ObsidianTide" apaga backups do Veeam e implanta ransomware via GPO
tag: core
---
# Alerta: grupo "ObsidianTide" apaga backups do Veeam e implanta ransomware via GPO

*CiberRadar · 05/11/2026*

Um relatório de resposta a incidentes descreve o modus operandi do grupo de ransomware (fictício neste exercício) **ObsidianTide**, ligado a ataques contra operadores logísticos na América Latina. A cadeia observada:

1. **Acesso inicial** com token de sessão do NetScaler (CVE-2023-4966).
2. Reconhecimento com `nltest`, `net group`, **AdFind** e **SharpHound**, a partir de uma estação comum.
3. **AnyDesk** instalado como serviço, com senha de acesso não supervisionado.
4. Dump de LSASS com `comsvcs.dll` (MiniDump) e **Kerberoasting** de contas de serviço.
5. Uso de conta de administrador de domínio para entrar nos controladores.
6. **Exfiltração com `rclone`** (renomeado), tipicamente 40 a 100 GB, durante a noite.
7. Credenciais do **Veeam** obtidas pela **CVE-2023-27532** (serviço na porta TCP 9401 em versões sem patch) ou pela conta de serviço, seguidas da exclusão de jobs e repositórios.
8. `vssadmin delete shadows`, `wbadmin delete catalog` e tentativas de parar o EDR.
9. **GPO** no domínio com tarefa agendada para detonar o criptografador **entre 02:00 e 04:00, de 4 a 5 dias após o acesso inicial**.

Segundo o relatório, as vítimas que isolaram a estação de pivô, encerraram as sessões VPN e desabilitaram as contas **antes da etapa 9** evitaram a criptografia, mas ainda tiveram de lidar com o vazamento de dados.

**Atenção:** esse grupo costuma deixar ferramentas "barulhentas" de outros criminosos sem tocar, o que ajuda a camuflar sua atividade.
