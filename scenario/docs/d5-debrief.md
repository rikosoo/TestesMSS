---
id: d5-debrief
day: 5
type: memo
source: Facilitador
title: Debrief e linha do tempo real do ataque
tag: adminonly
adminOnly: true
---
# Debrief: linha do tempo real

## Ator A: minerador oportunista (ruído e distração)
- 29/10 09:12: Log4Shell em `jenkins-ci01` a partir de 192.0.2.60 (CVE-2021-44228).
- 29/10 09:15: `curl ... | bash` baixa o XMRig de 192.0.2.88. Persistência via cron.
- Impacto: CPU 100%, conexão ao pool na porta 3333. **Sem movimentação lateral**.

## Ator B: afiliado de ransomware (ameaça real)
- 02/11 23:41: exploração do NetScaler (CVE-2023-4966) a partir de 198.51.100.77. Roubo do token da sessão 18423 de `jsilva`.
- 03/11 02:14: sessão 18423 reutilizada **sem LOGIN** de 198.51.100.77. RDP a `wks-log-0231`.
- 03/11 02:23 a 02:50: reconhecimento (`whoami`, `nltest`, AdFind, SharpHound).
- 04/11 01:50: AnyDesk instalado como serviço (persistência, 192.0.2.45 como C2 auxiliar).
- 05/11 02:30: dump de LSASS, Kerberoasting (`svc_backup`), logon como `adm.rcosta` no dc01 às 03:20.
- 05/11 22:10 a 06/11 00:50: exfiltração de 48 GB com rclone (`svcsync.exe`) do `fs01` para 198.51.100.200.
- 06/11 01:25 a 02:20: acesso ao Veeam (porta 9401 e `svc_backup`), exclusão de jobs e repositórios, `vssadmin delete shadows`, tentativa de parar o EDR.
- 06/11 02:40: criação da GPO "Windows Update Policy" com tarefa para **07/11 03:00**; `upd.exe` no SYSVOL.
- 07/11 03:00: detonação.

## Pontos para discutir
- O alerta "VPN geo anomaly" foi fechado automaticamente pelo MSP.
- Quem só olha o minerador fecha o incidente e perde o ransomware.
- O corte precisa incluir: sessões VPN, contas, estação de pivô, AnyDesk, GPO/SYSVOL, backups.
