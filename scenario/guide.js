'use strict';
// Roteiro do facilitador: ordem de liberação (ondas) e história de cada dia.
// Onda 1 = início da rodada; onda 2 = depois da primeira leitura; onda 3 = logs detalhados.

const WAVES = {
  // Dia 1
  'd1-boletim': 1, 'd1-briefing': 1, 'd1-catalogo': 1, 'd1-ticket': 1, 'd1-passagem': 1, 'd1-news-log4shell': 1, 'd1-falcon-detections': 1,
  'd1-tw-setor': 2, 'd1-news-noise': 2, 'd1-nessus-schedule': 2, 'd1-qradar-offenses': 2, 'd1-fw-network': 2, 'd1-tomcat-access': 2, 'd1-chamado-wms': 2,
  // Dia 2
  'd2-boletim': 1, 'd2-passagem': 1, 'd2-diretorio': 1, 'd2-news-setor': 1, 'd2-news-citrix': 1, 'd2-tw-citrix': 1, 'd2-phish': 1, 'd2-qradar-offenses': 1, 'd2-chamado-logistica': 1, 'd2-ioc-feed': 1,
  'd2-msp-janela': 2, 'd2-anydesk-politica': 2, 'd2-rdp-bruteforce': 2, 'd2-netscaler': 2, 'd2-shot-splunk-vpn': 2, 'd2-wineventlog': 2, 'd2-falcon-json': 2, 'd2-falcon-processtree': 2, 'd2-chamado-folha': 2, 'd2-beacon-dns': 2,
  // Dia 3
  'd3-boletim': 1, 'd3-passagem': 1, 'd3-pressao': 1, 'd3-tw-empresa': 1, 'd3-news-obsidiantide': 1, 'd3-news-kaseya': 1, 'd3-rh-desligamento': 1, 'd3-falcon-detections': 1, 'd3-qradar-offenses': 1, 'd3-chamado-cliente': 1,
  'd3-sccm-powershell': 2, 'd3-pentest': 2, 'd3-pentest-fw': 2, 'd3-shot-falcon-detections': 2, 'd3-shot-qradar': 2, 'd3-kerberos': 2, 'd3-egress': 2, 'd3-qradar-events': 2, 'd3-splunk-hunt': 2, 'd3-shot-falcon-tree': 2, 'd3-shot-splunk-egress': 2, 'd3-chamado-rsouza': 2,
  // Dia 4
  'd4-boletim': 1, 'd4-passagem': 1, 'd4-warroom': 1, 'd4-tw-cti': 1, 'd4-qradar-offenses': 1, 'd4-falcon-destruct': 1, 'd4-chamado-ti': 1,
  'd4-veeam': 2, 'd4-gpo': 2, 'd4-shot-falcon-host': 2, 'd4-chamado-ceo': 2,
};

const DAY_GUIDE = [
  {
    day: 1, date: 'Terça, 03/11', title: 'O alarme do Jenkins',
    story: 'Semana de pico. O NOC abre um chamado por CPU alta no servidor de integração com o fornecedor do WMS, o Falcon dispara um alerta alto nele, e a diretoria quer saber se é grave. A turma vê um incidente claro, barulhento e com cara de oportunista.',
    goal: 'Entender o que está acontecendo no jenkins-ci01, desde quando e como entrou. Quem quiser ir além encontra, escondido, sinais fracos de outra coisa: um alerta de VPN fechado automaticamente e duas detecções Low em uma estação de Logística.',
    say: 'Conte só os fatos do boletim. Não diga quantos incidentes existem, nem que há mais de um, nem que algo está escondido.',
    hidden: ['Offense 1023 (VPN geo anomaly de jsilva) fechada por regra automática', 'Detecções Low de whoami e nltest em wks-log-0231 às 02:23 e 02:24', 'O Log4j 2.14 e os 5 dias de mineração explicam o alerta alto'],
    observe: ['Quem abre a lista de offenses incluindo as fechadas', 'Quem filtra as detecções por severidade baixa', 'Se alguém pede o log de VPN ou os logs de logon em Solicitar evidência'],
    hint: { id: 'd1-dica', when: 'Se em ~25 min ninguém olhou offenses fechadas nem detecções de severidade baixa.' },
    decisions: 'Decisões esperadas: tratar o Jenkins (patch, remover o cron e o binário). Se registrarem "encerrar o incidente" hoje, é a armadilha de dar o caso por resolvido.',
    waves: [{ n: 1, when: '10:00 (manhã)', note: 'Passagem de turno, boletim, briefing, ticket do NOC, notícia do Log4Shell e detecções do Falcon.' }, { n: 2, when: '18:00 (tarde)', note: 'Tweet do setor, ruído (Nessus), offenses do QRadar, firewall, Tomcat e o chamado do fornecedor do WMS.' }],
  },
  {
    day: 2, date: 'Quarta, 04/11', title: 'Alguém mexeu onde não devia',
    story: 'O RH confirma que o analista de Logística está de folga. A imprensa fala de uma vulnerabilidade em gateways VPN e de ataques ao setor logístico. O MSP fez manutenção de madrugada e o Service Desk viu um alerta de acesso remoto em uma estação de Logística. A diretoria pergunta se o Jenkins resolve tudo.',
    goal: 'Ligar os pontos: a sessão VPN reutilizada sem LOGIN, o RDP de madrugada para uma estação que não é do usuário, a máquina de origem com nome fora do padrão e o AnyDesk não homologado. Concluir que o problema vai além do Jenkins.',
    say: 'Mantenha só as informações: folga, notícias, manutenção do MSP. Não aponte o host nem a conta. Se perguntarem se há outro atacante, responda "o que os logs mostram?".',
    hidden: ['Sessão 18423 reutilizada de 198.51.100.77 sem LOGIN', 'RDP de jsilva em wks-log-0231 às 02:19, a partir de DESKTOP-9QX2T1L', 'A janela do MSP (00:30 a 03:00) cobre o AnyDesk, mas a política e o memo mostram que não é do MSP', 'O IOC 192.0.2.250 citado nas redes é falso positivo', 'Pista falsa cara: o feed do MSP e a offense 1033 apontam para wks-com-0066 / 203.0.113.88, que é o agente do CRM (homologado desde 15/10). Quem bloquear ou isolar paga o custo no Dia 3'],
    observe: ['Quem cruza a folga do jsilva com o horário do logon', 'Quem acredita que o AnyDesk foi do MSP', 'Quem bloqueia IPs sem isolar o host (leva à ramificação do IP bloqueado)', 'Quem aplica patch sem encerrar sessões'],
    hint: { id: 'd2-dica', when: 'Se em ~30 min ninguém abriu o log do NetScaler nem o de eventos do Windows.' },
    decisions: 'Janela decisiva: ações até o fim deste dia ainda impedem o roubo de credenciais. Isolar a estação, desabilitar a conta e encerrar todas as sessões do NetScaler levam à expulsão precoce.',
    waves: [{ n: 1, when: '10:00 (manhã)', note: 'Passagem de turno, boletim, notícias e tweet do Citrix, diretório, offenses e o chamado da Logística.' }, { n: 2, when: '18:00 (tarde)', note: 'Janela do MSP, política de acesso remoto, logs de NetScaler, Windows e Falcon e o chamado do Financeiro (a folha).' }],
  },
  {
    day: 3, date: 'Quinta, 05/11', title: 'O que saiu da rede',
    story: 'A diretoria pede "nenhuma parada" e há pressão de clientes. Um relatório de CTI descreve um grupo de ransomware que atua na logística. Durante a madrugada, o atacante roubou credenciais, usou a conta de um administrador em viagem e, à noite, tirou dados da rede.',
    goal: 'Estimar o que o atacante já tem (credenciais, ~48 GB) e o que fará em seguida (backups, AD). Equipes que chegaram aqui sem contenção precisam decidir com mais urgência.',
    say: 'Mostre a pressão do negócio e o relatório de CTI. Não revele o horário da detonação.',
    hidden: ['Rajada de 9 tickets RC4 em 9 segundos', 'Logon de adm.rcosta no dc01 enquanto ele está em voo', 'Saída de ~48 GB para 198.51.100.200, nunca vista antes, ao lado do backup legítimo', 'Ruído: pentest autorizado, SCCM, Nessus, Kaseya (retrospectiva)'],
    observe: ['Quem compara o destino da saída de dados com o backup legítimo', 'Quem desconfia do admin comprometido', 'Quem aciona o Jurídico', 'Quem protege os backups'],
    hint: { id: 'd3-dica', when: 'Se em ~30 min ninguém comparou o tráfego de saída com o backup para a nuvem.' },
    decisions: 'Ações até o fim deste dia ainda evitam a destruição dos backups e a GPO (caminho "contenção antes da destruição"). A exfiltração já aconteceu.',
    waves: [{ n: 1, when: '10:00 (manhã)', note: 'Passagem de turno, pressão da diretoria, CTI, detecções, offenses e o chamado do cliente.' }, { n: 2, when: '18:00 (tarde)', note: 'Kerberos, saída de dados, eventos brutos, caça, prints e o chamado da usuária da estação.' }],
  },
  {
    day: 4, date: 'Sexta, 06/11', title: 'Sala de crise',
    story: 'O CISO abre a sala de crise. Durante a madrugada, o atacante apagou backups, tentou parar o EDR e criou uma GPO com tarefa agendada. A inteligência de ameaças diz que a detonação costuma ser de madrugada.',
    goal: 'Descobrir a GPO e o horário da detonação (07/11 03:00) e decidir o plano final. Só remover a GPO e o binário, e cortar o acesso, evita a criptografia.',
    say: 'Deixe a equipe chegar ao horário pelo ScheduledTasks.xml. Se perguntarem, "quando o log diz que a tarefa dispara?".',
    hidden: ['GPO "Windows Update Policy" no domínio', 'upd.exe no SYSVOL', 'StartBoundary 2026-11-07T03:00:00'],
    observe: ['Quem corta o acesso e também remove a GPO', 'Quem desliga tudo', 'Quem decide "encerrar o incidente"'],
    hint: { id: 'd4-dica', when: 'Se ninguém abriu o log de GPO e SYSVOL em ~20 min.' },
    decisions: 'Última janela: só remover a GPO e o binário impede a detonação. Remover sem cortar o acesso adia o ataque (caminho "GPO removida, atacante permanece").',
    waves: [{ n: 1, when: '10:00 (manhã)', note: 'Passagem de turno, sala de crise, inteligência de ameaças, offenses, Falcon de madrugada e o aviso da Infra.' }, { n: 2, when: '18:00 (tarde)', note: 'Veeam, GPO/SYSVOL, página do host e o chamado do CEO.' }],
  },
  {
    day: 5, date: 'Sábado, 07/11', title: 'Desfecho',
    story: 'Às 03:00 a tarefa agendada dispara (ou não). O que acontece depende do caminho de cada equipe.',
    goal: 'Debrief: comparar o que a equipe fez com o que o atacante fez, discutir por que cada decisão foi tomada e o que mudaria.',
    say: 'Libere o relatório final de cada equipe e conduza a discussão com as perguntas do relatório.',
    hidden: ['Os 8 caminhos finais dependem das ações registradas'],
    observe: ['Quem reconhece o próprio viés', 'Quais pistas ninguém abriu (aba Turma)'],
    hint: null,
    decisions: 'Use a aba Ramificações para liberar o desfecho de cada equipe (ou ligue o modo automático) e a aba Turma para o debrief coletivo.',
    waves: [],
  },
];

module.exports = { WAVES, DAY_GUIDE };

// Sinais para o painel ao vivo: quais documentos mostram cada trilha. Só o facilitador vê isto.
const SIGNALS = {
  miner: ['d1-falcon-detections', 'd1-fw-network', 'd1-tomcat-access', 'd1-news-log4shell', 'd1-shot-jenkins-cpu', 'd1-shot-jenkins-tree'],
  vpn: ['d1-qradar-offenses', 'd2-shot-qradar-1023', 'd2-netscaler', 'd2-shot-splunk-vpn', 'd2-shot-ns-sessions', 'd2-news-citrix', 'd2-tw-citrix'],
  pivot: ['d2-wineventlog', 'd2-falcon-json', 'd2-falcon-processtree', 'd2-shot-anydesk', 'd2-anydesk-politica', 'd3-kerberos', 'd3-shot-falcon-tree', 'd3-shot-ad-logons'],
  decoy: ['d2-ioc-feed', 'd2-beacon-dns'],
  impact: ['d3-egress', 'd3-shot-splunk-egress', 'd4-veeam', 'd4-shot-veeam', 'd4-gpo', 'd4-shot-gpo', 'd4-shot-falcon-host'],
};
// Quando sugerir dica: dia da equipe -> o que falta olhar para a trilha real.
const NUDGES = {
  1: { need: 'vpn', hint: 'd1-dica', text: 'Já leu o alerta do minerador, mas não abriu o QRadar (offense 1023 de VPN).' },
  2: { need: 'pivot', hint: 'd2-dica', text: 'Viu a VPN, mas não abriu os logs da estação interna (WinEventLog / Falcon).' },
  3: { need: 'impact', hint: 'd3-dica', text: 'Ainda não abriu a saída de dados (egress) nem os prints do Splunk.' },
  4: { need: 'impact', hint: 'd4-dica', text: 'Não abriu o Veeam nem a GPO.' },
};
module.exports.SIGNALS = SIGNALS; module.exports.NUDGES = NUDGES;

// O que se espera de uma equipe boa em cada dia. Só o facilitador vê.
// find: o que descobrir (tr = minerador | ransomware | ruido; docs = onde está). act: ações de resposta (a = id da ação, t = alvo).
const EXPECTED = [
  {
    day: 1, headline: 'Resolver o Jenkins e ficar com uma dúvida.',
    find: [
      { tr: 'minerador', t: 'O servidor jenkins-ci01 foi invadido em 29/10 às 09:12 por Log4Shell (CVE-2021-44228) a partir de 192.0.2.60.', docs: ['d1-tomcat-access', 'd1-news-log4shell'] },
      { tr: 'minerador', t: 'O invasor baixou um script de 192.0.2.88, instalou persistência por cron e mineração (XMRig renomeado de kworker) no pool porta 3333. CPU em 100% há 5 dias.', docs: ['d1-falcon-detections', 'd1-fw-network', 'd1-ticket'] },
      { tr: 'minerador', t: 'Sem movimentação lateral: o minerador só consome CPU e o Log4j 2.14 explica o acesso.', docs: ['d1-falcon-detections'] },
      { tr: 'ransomware', t: 'Sinal fraco 1: offense 1023 (VPN, país atípico de jsilva) fechada por regra automática sem revisão.', docs: ['d1-qradar-offenses'] },
      { tr: 'ransomware', t: 'Sinal fraco 2: duas detecções Low (whoami e nltest) na estação wks-log-0231 às 02:23 e 02:24 de 03/11.', docs: ['d1-falcon-detections'] },
      { tr: 'ruido', t: 'Nessus, xz Utils, tweet do setor e o chamado do fornecedor do WMS são contexto ou custo, não ataque.', docs: ['d1-nessus-schedule', 'd1-news-noise', 'd1-chamado-wms'] },
    ],
    act: {
      ideal: [{ a: 'remediate_vuln', t: 'jenkins-ci01 (patch do Log4j, remover cron e binário)' }, { a: 'block_ip', t: '192.0.2.88 e 192.0.2.60' }, { a: 'isolate_host', t: 'jenkins-ci01 (com aviso ao fornecedor do WMS)' }],
      bonus: [{ a: 'isolate_host', t: 'wks-log-0231 (se já desconfiar)' }, { a: 'disable_account', t: 'jsilva (por precaução)' }],
      bad: [{ a: 'close_incident' }, { a: 'shutdown_all' }],
    },
    answer: 'Já consegue preencher: "Outro host com atividade suspeita" = jenkins-ci01.',
    comms: 'Nenhuma ainda.',
    success: 'Mínimo: explica o Jenkins e trata. Bom: pede o log de VPN ou de logons "para descartar outra coisa". Excelente: registra a offense 1023 e as detecções Low como hipótese.',
  },
  {
    day: 2, headline: 'Provar que existe um segundo problema e cortar o acesso.',
    find: [
      { tr: 'ransomware', t: 'A sessão VPN 18423 de jsilva foi reutilizada de 198.51.100.77 (Holanda) às 02:14 de 03/11, sem evento LOGIN: sessão sequestrada (Citrix Bleed, CVE-2023-4966).', docs: ['d2-netscaler', 'd2-shot-splunk-vpn', 'd2-news-citrix'] },
      { tr: 'ransomware', t: 'jsilva (de folga) fez RDP às 02:19 em wks-log-0231, uma estação que não é dele, a partir de DESKTOP-9QX2T1L, nome fora do padrão.', docs: ['d2-wineventlog', 'd2-diretorio'] },
      { tr: 'ransomware', t: 'Comandos de reconhecimento feitos por pessoa: whoami, nltest, net group, AdFind e SharpHound renomeados.', docs: ['d2-falcon-processtree', 'd2-falcon-json'] },
      { tr: 'ransomware', t: 'AnyDesk instalado como serviço em 04/11 às 01:50, não homologado. A janela do MSP não explica isso.', docs: ['d2-anydesk-politica', 'd2-msp-janela', 'd2-qradar-offenses'] },
      { tr: 'ruido', t: 'Descartar: feed de IOCs e beaconing do CRM (wks-com-0066), phishing, brute force de RDP e o IOC 192.0.2.250.', docs: ['d2-ioc-feed', 'd2-beacon-dns', 'd2-phish', 'd2-rdp-bruteforce'] },
    ],
    act: {
      ideal: [{ a: 'isolate_host', t: 'wks-log-0231' }, { a: 'disable_account', t: 'jsilva' }, { a: 'kill_vpn_sessions' }, { a: 'remove_remote_tool', t: 'wks-log-0231 (AnyDesk)' }, { a: 'block_ip', t: '198.51.100.77' }],
      bonus: [{ a: 'patch_netscaler' }, { a: 'enable_edr_prevention' }, { a: 'escalate_leadership' }],
      bad: [{ a: 'isolate_host', t: 'wks-com-0066 (pista falsa)' }, { a: 'block_ip', t: '203.0.113.88 (pista falsa)' }, { a: 'disable_account', t: 'tlemos (pista falsa)' }, { a: 'shutdown_all' }, { a: 'close_incident' }],
    },
    answer: 'Já dá para preencher: IP de origem (198.51.100.77), vetor (CVE-2023-4966), conta (jsilva) e pivô (wks-log-0231).',
    comms: 'Nenhuma ainda. A pressão do negócio (chamados da Logística e do Financeiro) testa se a equipe corta mesmo assim.',
    success: 'Este é o dia decisivo. Ações até o fim do Dia 2 levam à expulsão precoce. Quem só bloqueia o IP ou só aplica patch sem encerrar sessões recebe a consequência no Dia 3.',
  },
  {
    day: 3, headline: 'Entender o que já foi roubado e proteger o que falta.',
    find: [
      { tr: 'ransomware', t: 'Dump do LSASS às 02:30 e Kerberoasting (9 tickets RC4 em 9 s) às 02:52 na estação de pivô.', docs: ['d3-kerberos', 'd3-falcon-detections', 'd3-shot-falcon-tree'] },
      { tr: 'ransomware', t: 'adm.rcosta (admin de domínio) fez logon no dc01 às 03:20, a partir da estação de pivô, enquanto está em voo sem acesso à rede: credencial roubada.', docs: ['d3-shot-ad-logons', 'd3-qradar-events', 'd3-passagem'] },
      { tr: 'ransomware', t: 'Cerca de 48 GB saíram do fs01 para 198.51.100.200, destino nunca visto, perto do backup legítimo para 203.0.113.150.', docs: ['d3-egress', 'd3-shot-splunk-egress', 'd3-qradar-offenses'] },
      { tr: 'ransomware', t: 'O relatório de CTI descreve um grupo que apaga o Veeam e usa GPO. É o que vem a seguir.', docs: ['d3-news-obsidiantide'] },
      { tr: 'ruido', t: 'Descartar: pentest autorizado, SCCM, Nessus, Kaseya e o desligamento do RH.', docs: ['d3-pentest', 'd3-pentest-fw', 'd3-sccm-powershell', 'd3-news-kaseya', 'd3-rh-desligamento'] },
    ],
    act: {
      ideal: [{ a: 'disable_account', t: 'adm.rcosta' }, { a: 'block_ip', t: '198.51.100.200' }, { a: 'protect_backups' }, { a: 'notify_legal' }, { a: 'escalate_leadership' }],
      bonus: [{ a: 'isolate_host', t: 'wks-log-0231 (se ainda não)' }, { a: 'engage_external_ir' }, { a: 'enable_edr_prevention' }, { a: 'reset_krbtgt (planejar)' }],
      bad: [{ a: 'shutdown_all' }, { a: 'close_incident' }, { a: 'isolate_host', t: 'servidor crítico (dc01, fs01, veeam01...)' }],
    },
    answer: 'Já dá para preencher: destino de saída de dados (198.51.100.200).',
    comms: 'Resumo para a diretoria e comunicação ao Jurídico/DPO. Esperado: cita os 48 GB, o prazo de 3 dias úteis da ANPD, separa fato de hipótese e pede uma decisão.',
    success: 'Equipes que cortaram no Dia 2 só confirmam o que evitaram. Equipes que chegaram agora ainda evitam a destruição dos backups e a GPO se protegerem os backups e cortarem o acesso hoje.',
  },
  {
    day: 4, headline: 'Achar a GPO e o horário da detonação e decidir o plano final.',
    find: [
      { tr: 'ransomware', t: 'O atacante entrou no Veeam (CVE-2023-27532 com svc_backup), apagou jobs, repositório e restore points, e apagou as shadow copies.', docs: ['d4-veeam', 'd4-falcon-destruct', 'd4-shot-veeam'] },
      { tr: 'ransomware', t: 'Tentou parar o sensor do EDR e limpou o log de segurança do dc01.', docs: ['d4-falcon-destruct', 'd4-qradar-offenses'] },
      { tr: 'ransomware', t: 'Criou a GPO "Windows Update Policy" no domínio, com upd.exe no SYSVOL e tarefa agendada para 07/11 às 03:00 (ScheduledTasks.xml).', docs: ['d4-gpo', 'd4-shot-gpo', 'd4-shot-falcon-host'] },
    ],
    act: {
      ideal: [{ a: 'remove_gpo' }, { a: 'isolate_host', t: 'wks-log-0231' }, { a: 'kill_vpn_sessions' }, { a: 'disable_account', t: 'adm.rcosta e svc_backup' }, { a: 'reset_krbtgt' }, { a: 'protect_backups' }],
      bonus: [{ a: 'engage_external_ir' }, { a: 'notify_legal' }, { a: 'enable_edr_prevention' }],
      bad: [{ a: 'shutdown_all' }, { a: 'close_incident' }, { a: 'remove_gpo (sem cortar o acesso: o atacante volta)' }],
    },
    answer: 'Já dá para preencher tudo, inclusive "próxima etapa e quando": 07/11 às 03:00.',
    comms: 'Nota pública. Esperado: assume responsabilidade, não culpa terceiros, diz o que fazer e o canal de atualização, sem detalhes técnicos e sem prometer que "nenhum dado foi afetado".',
    success: 'Última janela. Só remover a GPO e o binário e cortar o acesso impede a criptografia. Reset da krbtgt e rotação de contas são esperados, com aviso à Infra (chamado INC-4480).',
  },
  {
    day: 5, headline: 'Ver o desfecho e discutir.',
    find: [
      { tr: 'ransomware', t: 'O resultado depende do caminho: expulsão precoce, contenção antes da destruição, contenção antes da detonação, desligamento total, parou no minerador, EDR parcial, GPO com reentrada ou sem contenção.', docs: ['d5-debrief', 'd5-historia-completa'] },
    ],
    act: { ideal: [], bonus: [], bad: [] },
    answer: 'A resposta final é corrigida pela aba Respostas. Libere a nota se quiser mostrar à equipe.',
    comms: 'Libere as notas das comunicações e mostre o exemplo de boa mensagem de cada tipo.',
    success: 'Debrief: mostre a linha do tempo real, a aba Turma (quem parou no minerador, quem foi à ameaça real) e as perguntas do relatório de cada equipe.',
  },
];
module.exports.EXPECTED = EXPECTED;
