---
id: d3-br-anydesk-persist
day: 3
type: evidence
source: Splunk + Falcon
title: Após cortar a VPN: atividade continua via AnyDesk (05/11 00:00 a 03:30)
tag: branch
branch: true
---
# index=netscaler client_ip=198.51.100.77 earliest=11/05:00:00 | + Falcon NetworkConnect de wks-log-0231
2026-11-05T00:12:41.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=HTTPREQUEST session_id=18423 client_ip=198.51.100.77 geo=NL status=401 note="session terminated"
2026-11-05T00:12:44.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=LOGIN_FAILED user=jsilva client_ip=198.51.100.77 geo=NL reason=session_invalid
2026-11-05T01:22:05.000-03:00 falcon NetworkConnectIP4 ComputerName=WKS-LOG-0231 ContextBaseFileName=AnyDesk.exe RemoteAddressIP4=203.0.113.88 RemotePort=443 (relay)
2026-11-05T01:22:09.000-03:00 falcon UserLogon ComputerName=WKS-LOG-0231 UserName=jsilva LogonType_decimal=10 RemoteAddressIP4=127.0.0.1 note="sessão via AnyDesk (loopback)"
2026-11-05T02:30:11.000-03:00 falcon ProcessRollup2 ComputerName=WKS-LOG-0231 UserName=jsilva CommandLine="rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 724 C:\ProgramData\Intel\l.dmp full"
2026-11-05T02:52:28.000-03:00 falcon DetectionSummary severity=High tactic="Credential Access" technique=T1558.003 host=wks-log-0231
2026-11-05T03:20:11.000-03:00 host=dc01 sourcetype=WinEventLog:Security EventCode=4624 Logon_Type=3 Account_Name=adm.rcosta Source_Network_Address=10.20.30.231 Workstation_Name=DESKTOP-9QX2T1L
# Observação: o IP de origem da VPN não aparece mais, mas a atividade interna da estação-pivô continua idêntica.
