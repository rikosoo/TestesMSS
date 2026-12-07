---
id: d4-br-eviction-after-exfil
day: 4
type: evidence
source: Splunk + Falcon
title: Tentativas de retorno após a contenção (06/11 00:00 a 04:00)
tag: branch
branch: true
---
# index=wineventlog OR index=netscaler earliest=11/06:00:00 latest=11/06:04:00 (contas e IPs do atacante)
2026-11-06T00:20:14.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=HTTPREQUEST session_id=18423 client_ip=198.51.100.77 geo=NL status=401 note="session terminated"
2026-11-06T00:46:51.000-03:00 host=dc01 sourcetype=WinEventLog:Security EventCode=4625 Logon_Type=3 Account_Name=adm.rcosta Source_Network_Address=10.20.30.231 Failure_Reason="Account currently disabled"
2026-11-06T01:25:02.000-03:00 falcon NetworkConnectIP4 ComputerName=WKS-LOG-0231 ContextBaseFileName=AnyDesk.exe result=blocked-by-containment
2026-11-06T01:31:12.000-03:00 host=veeam01 sourcetype=veeam:log msg="User ATLANTICA\svc_backup login FAILED (account disabled)"
2026-11-06T02:40:03.000-03:00 host=dc01 sourcetype=WinEventLog:Security EventCode=5136 note="nenhuma alteração de gPLink em DC=atlantica,DC=local desde 05/11"
# Observação: as tentativas de destruir backups e criar a GPO nunca ocorreram. A conta svc_backup e adm.rcosta estavam desabilitadas.
