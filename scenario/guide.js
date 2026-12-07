'use strict';
// Roteiro do facilitador: ordem de liberação (ondas) e história de cada dia.
// Onda 1 = início da rodada; onda 2 = depois da primeira leitura; onda 3 = logs detalhados.

const WAVES = {
  // Dia 1
  'd1-boletim': 1, 'd1-briefing': 1, 'd1-catalogo': 1, 'd1-ticket': 1,
  'd1-news-log4shell': 2, 'd1-tw-setor': 2, 'd1-news-noise': 2, 'd1-nessus-schedule': 2, 'd1-qradar-offenses': 2,
  'd1-falcon-detections': 3, 'd1-fw-network': 3, 'd1-tomcat-access': 3,
  // Dia 2
  'd2-boletim': 1, 'd2-diretorio': 1, 'd2-news-setor': 1, 'd2-news-citrix': 1, 'd2-tw-citrix': 1, 'd2-phish': 1,
  'd2-msp-janela': 2, 'd2-anydesk-politica': 2, 'd2-qradar-offenses': 2, 'd2-rdp-bruteforce': 2,
  'd2-netscaler': 3, 'd2-shot-splunk-vpn': 3, 'd2-wineventlog': 3, 'd2-falcon-json': 3, 'd2-falcon-processtree': 3,
  // Dia 3
  'd3-boletim': 1, 'd3-pressao': 1, 'd3-tw-empresa': 1, 'd3-news-obsidiantide': 1, 'd3-news-kaseya': 1, 'd3-rh-desligamento': 1,
  'd3-falcon-detections': 2, 'd3-qradar-offenses': 2, 'd3-sccm-powershell': 2, 'd3-pentest': 2, 'd3-pentest-fw': 2, 'd3-shot-falcon-detections': 2, 'd3-shot-qradar': 2,
  'd3-kerberos': 3, 'd3-egress': 3, 'd3-qradar-events': 3, 'd3-splunk-hunt': 3, 'd3-shot-falcon-tree': 3, 'd3-shot-splunk-egress': 3,
  // Dia 4
  'd4-boletim': 1, 'd4-warroom': 1, 'd4-tw-cti': 1,
  'd4-qradar-offenses': 2, 'd4-falcon-destruct': 2,
  'd4-veeam': 3, 'd4-gpo': 3, 'd4-shot-falcon-host': 3,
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
    waves: [{ n: 1, when: 'Início (0 min)', note: 'Contexto e o chamado.' }, { n: 2, when: 'Após ~15 min de leitura', note: 'Notícia de Log4Shell, ruído e a lista de offenses.' }, { n: 3, when: 'Quando pedirem logs ou após ~30 min', note: 'Falcon, firewall e Tomcat do Jenkins.' }],
  },
  {
    day: 2, date: 'Quarta, 04/11', title: 'Alguém mexeu onde não devia',
    story: 'O RH confirma que o analista de Logística está de folga. A imprensa fala de uma vulnerabilidade em gateways VPN e de ataques ao setor logístico. O MSP fez manutenção de madrugada e o Service Desk viu um alerta de acesso remoto em uma estação de Logística. A diretoria pergunta se o Jenkins resolve tudo.',
    goal: 'Ligar os pontos: a sessão VPN reutilizada sem LOGIN, o RDP de madrugada para uma estação que não é do usuário, a máquina de origem com nome fora do padrão e o AnyDesk não homologado. Concluir que o problema vai além do Jenkins.',
    say: 'Mantenha só as informações: folga, notícias, manutenção do MSP. Não aponte o host nem a conta. Se perguntarem se há outro atacante, responda "o que os logs mostram?".',
    hidden: ['Sessão 18423 reutilizada de 198.51.100.77 sem LOGIN', 'RDP de jsilva em wks-log-0231 às 02:19, a partir de DESKTOP-9QX2T1L', 'A janela do MSP (00:30 a 03:00) cobre o AnyDesk, mas a política e o memo mostram que não é do MSP', 'O IOC 192.0.2.250 citado nas redes é falso positivo'],
    observe: ['Quem cruza a folga do jsilva com o horário do logon', 'Quem acredita que o AnyDesk foi do MSP', 'Quem bloqueia IPs sem isolar o host (leva à ramificação do IP bloqueado)', 'Quem aplica patch sem encerrar sessões'],
    hint: { id: 'd2-dica', when: 'Se em ~30 min ninguém abriu o log do NetScaler nem o de eventos do Windows.' },
    decisions: 'Janela decisiva: ações até o fim deste dia ainda impedem o roubo de credenciais. Isolar a estação, desabilitar a conta e encerrar todas as sessões do NetScaler levam à expulsão precoce.',
    waves: [{ n: 1, when: 'Início (0 min)', note: 'Boletim, notícias, redes sociais e o diretório de contas.' }, { n: 2, when: 'Após ~15 min', note: 'Janela do MSP, política de acesso remoto, offenses e ruído de RDP.' }, { n: 3, when: 'Quando pedirem logs ou após ~30 min', note: 'NetScaler, logs de Windows e Falcon.' }],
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
    waves: [{ n: 1, when: 'Início (0 min)', note: 'Pressão do negócio, relatório de CTI, retrospectiva e RH.' }, { n: 2, when: 'Após ~15 min', note: 'Detecções, offenses, prints e ruído.' }, { n: 3, when: 'Quando pedirem logs ou após ~30 min', note: 'Kerberos, saída de dados, eventos brutos e caça.' }],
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
    waves: [{ n: 1, when: 'Início (0 min)', note: 'Sala de crise e inteligência de ameaças.' }, { n: 2, when: 'Após ~15 min', note: 'Offenses e Falcon de madrugada.' }, { n: 3, when: 'Quando pedirem logs ou após ~25 min', note: 'Veeam, GPO/SYSVOL e host.' }],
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
