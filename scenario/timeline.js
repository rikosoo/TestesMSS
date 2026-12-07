'use strict';
// Dados do relatório final: linha do tempo do atacante, avaliação das decisões, pistas e perguntas de debrief.
// Uma ação do Dia N tem efeito ao fim da rodada, então só impede eventos de dias posteriores a N.

const PIVOT = 'wks-log-0231|0231';
const DAYS = { 1: '03/11', 2: '04/11', 3: '05/11', 4: '06/11', 5: '07/11' };

// kind: 'atacante' (ransomware) | 'distracao' (minerador). stop: lista de condições; basta uma para o evento ser evitado.
const EVENTS = [
  { day: 1, time: '02/11 23:41', kind: 'atacante', text: 'Sonda o endpoint OpenID do NetScaler e vaza o token da sessão 18423 (jsilva).', stop: [] },
  { day: 1, time: '03/11 02:14', kind: 'atacante', text: 'Reutiliza a sessão sem LOGIN a partir de 198.51.100.77 e abre RDP em wks-log-0231 (02:19).', stop: [] },
  { day: 1, time: '03/11 02:23', kind: 'atacante', text: 'Reconhecimento do domínio: whoami, nltest, net group, AdFind e SharpHound.', stop: [] },
  { day: 1, time: '03/11 13:58', kind: 'distracao', text: 'O minerador em jenkins-ci01 (CPU 100%) gera o alerta High e prende a atenção do SOC.', stop: [] },
  { day: 2, time: '04/11 01:50', kind: 'atacante', text: 'Instala o AnyDesk como serviço em wks-log-0231, com senha de acesso não supervisionado.',
    stop: [{ any: [{ a: 'isolate_host', t: PIVOT, by: 1 }, { a: 'disable_account', t: 'jsilva', by: 1 }, { a: 'kill_vpn_sessions', by: 1 }] }] },
  { day: 3, time: '05/11 02:30', kind: 'atacante', text: 'Despeja a memória do LSASS (comsvcs.dll) na estação de pivô.',
    stop: [{ any: [{ a: 'isolate_host', t: PIVOT, by: 2 }] }, { all: [{ a: 'kill_vpn_sessions', by: 2 }, { a: 'remove_remote_tool', t: 'anydesk|0231', by: 2 }] }] },
  { day: 3, time: '05/11 02:52', kind: 'atacante', text: 'Kerberoasting: 9 tickets RC4 de contas de serviço em 9 segundos.',
    stop: [{ any: [{ a: 'isolate_host', t: PIVOT, by: 2 }] }, { all: [{ a: 'kill_vpn_sessions', by: 2 }, { a: 'remove_remote_tool', t: 'anydesk|0231', by: 2 }] }] },
  { day: 3, time: '05/11 03:20', kind: 'atacante', text: 'Entra no dc01 como adm.rcosta (pass-the-hash, máquina DESKTOP-9QX2T1L) e extrai o NTDS.dit.',
    stop: [{ any: [{ a: 'isolate_host', t: PIVOT, by: 2 }] }, { any: [{ a: 'disable_account', t: 'rcosta', by: 2 }] }] },
  { day: 3, time: '05/11 22:10', kind: 'atacante', text: 'Exfiltra ~48 GB do fs01 com rclone renomeado para 198.51.100.200 (até 06/11 00:50).',
    stop: [{ any: [{ a: 'isolate_host', t: PIVOT, by: 2 }] }, { any: [{ a: 'block_ip', t: '198.51.100.200', by: 2 }] }, { any: [{ a: 'disable_account', t: 'rcosta', by: 2 }] }] },
  { day: 4, time: '06/11 01:25', kind: 'atacante', text: 'Acessa o Veeam (porta 9401 e svc_backup) e apaga jobs, repositório e restore points.',
    stop: [{ any: [{ a: 'isolate_host', t: PIVOT, by: 3 }] }, { any: [{ a: 'protect_backups', by: 3 }] }, { any: [{ a: 'disable_account', t: 'svc_backup', by: 3 }] }] },
  { day: 4, time: '06/11 02:18', kind: 'atacante', text: 'Apaga shadow copies e o catálogo de backup e tenta parar o sensor do EDR.',
    stop: [{ any: [{ a: 'isolate_host', t: PIVOT, by: 3 }] }, { any: [{ a: 'enable_edr_prevention', by: 3 }] }] },
  { day: 4, time: '06/11 02:40', kind: 'atacante', text: 'Cria a GPO "Windows Update Policy" e grava o upd.exe no SYSVOL, com tarefa agendada para 07/11 03:00.',
    stop: [{ any: [{ a: 'isolate_host', t: PIVOT, by: 3 }] }, { all: [{ a: 'kill_vpn_sessions', by: 3 }, { a: 'disable_account', t: 'rcosta', by: 3 }] }] },
  { day: 5, time: '07/11 03:00', kind: 'atacante', text: 'A tarefa agendada executa o upd.exe em 612 hosts (criptografia em massa).', stop: [], stopPaths: ['path-early-eviction', 'path-pre-destruction', 'path-pre-detonation'] },
];

// Avaliação das decisões. best = último dia na janela ideal; ok = último dia em que ainda teve efeito útil.
const ASSESS = [
  { a: 'isolate_host', t: PIVOT, key: true, best: 2, ok: 4, label: 'Isolar a estação de pivô (wks-log-0231)', why: 'Corta o ponto de apoio do atacante. Até o Dia 2 impede o roubo de credenciais; depois disso só limita o que vem a seguir.' },
  { a: 'disable_account', t: 'jsilva', key: true, best: 2, ok: 4, label: 'Desabilitar a conta jsilva (acesso inicial)', why: 'A sessão VPN roubada pertence a essa conta.' },
  { a: 'disable_account', t: 'rcosta', key: true, best: 3, ok: 4, label: 'Desabilitar a conta adm.rcosta (admin de domínio)', why: 'O admin estava em voo e não fez os logons. Desabilitar até o Dia 3 impede o uso dos privilégios para destruir backups e criar a GPO.' },
  { a: 'kill_vpn_sessions', key: true, best: 2, ok: 4, label: 'Encerrar todas as sessões ativas do NetScaler', why: 'Patch não derruba sessões já roubadas. Sem isso, o token continua válido.' },
  { a: 'remove_remote_tool', t: 'anydesk|0231', key: false, best: 2, ok: 4, label: 'Remover o AnyDesk não autorizado', why: 'É o canal de persistência do atacante, independente da VPN.' },
  { a: 'block_ip', t: '198.51.100.77|198.51.100.200|192.0.2.45', key: false, best: 2, ok: 4, label: 'Bloquear IPs do atacante', why: 'Útil, mas sozinho o atacante troca de canal (AnyDesk, outro IP).' },
  { a: 'protect_backups', key: true, best: 3, ok: 4, label: 'Proteger os backups (imutável, credenciais, patch Veeam)', why: 'Sem isso, o Veeam é apagado na madrugada de 06/11, o que inviabiliza a recuperação.' },
  { a: 'enable_edr_prevention', key: false, best: 3, ok: 4, label: 'Ligar o EDR em modo de prevenção no grupo Logística', why: 'O grupo estava em detect-only. Prevenção bloqueia a destruição de recuperação, mas não a criação da GPO.' },
  { a: 'remove_gpo', key: true, best: 4, ok: 4, label: 'Remover a GPO e o upd.exe do SYSVOL', why: 'É a única ação que impede a detonação de 07/11 03:00 quando o atacante já criou a GPO.' },
  { a: 'reset_krbtgt', key: false, best: 4, ok: 5, label: 'Resetar a krbtgt duas vezes', why: 'Necessário depois do roubo do NTDS.dit para invalidar tickets forjados.' },
  { a: 'notify_legal', key: true, best: 3, ok: 5, label: 'Acionar Jurídico e DPO (LGPD / ANPD)', why: 'Há exfiltração de dados pessoais, e o prazo de comunicação começa na ciência do risco.' },
  { a: 'escalate_leadership', key: false, best: 3, ok: 5, label: 'Escalar para a diretoria e abrir sala de crise', why: 'Decisões como isolar sistemas em pico de operação exigem apoio da diretoria.' },
  { a: 'engage_external_ir', key: false, best: 3, ok: 5, label: 'Contratar consultoria externa de resposta a incidentes', why: 'Validação independente e capacidade extra.' },
  { a: 'remediate_vuln', t: 'jenkins|log4j', kind: 'neutral', label: 'Tratar o minerador (jenkins-ci01)', why: 'Correto e necessário, mas não era a ameaça principal. O risco é achar que o incidente acabou.' },
  { a: 'isolate_host', t: 'jenkins', kind: 'neutral', label: 'Isolar o jenkins-ci01 (minerador)', why: 'Correto para o minerador, mas não contém o atacante real.' },
  { a: 'isolate_host', t: 'dc01|dc02|fs01|fs02|erp-db01|veeam01|ns-gw01', kind: 'bad', label: 'Isolar um servidor crítico', why: 'Derruba serviços e o atacante não está nesse host. Custo sem benefício.' },
  { a: 'isolate_host', t: 'wks-com-0066|0066', kind: 'bad', label: 'Isolar wks-com-0066 (agente do CRM)', why: 'Pista falsa: o beacon é o agente SalesPortal (CAB-2291), ativo desde 15/10 e anterior ao ataque. Custa um dia de vendas e desvia o foco.' },
  { a: 'block_ip', t: '203.0.113.88', kind: 'bad', label: 'Bloquear 203.0.113.88 (CRM legítimo)', why: 'IOC antigo de 2023 (IP reatribuído ao SalesPortal). Derruba o CRM do Comercial sem tocar no atacante.' },
  { a: 'disable_account', t: 'tlemos', kind: 'bad', label: 'Desabilitar tlemos (usuária do CRM)', why: 'Conta legítima. A origem do beacon é o agente do CRM, não a usuária.' },
  { a: 'shutdown_all', kind: 'bad', label: 'Desligar servidores e VPN (parada geral)', why: 'Para a operação e a GPO continua no AD. Troca um risco por outro.' },
  { a: 'close_incident', kind: 'bad', label: 'Encerrar o incidente como resolvido', why: 'Só valeria com todos os atores erradicados; aqui o ransomware ainda estava ativo.' },
];

// Pistas que levam ao atacante real (e o que cada uma mostra).
const CLUES = [
  { id: 'd1-qradar-offenses', why: 'A offense 1023 (VPN geo anomaly de jsilva) foi fechada por uma regra automática.' },
  { id: 'd2-netscaler', why: 'A sessão 18423 é reutilizada de outro país sem evento de LOGIN.' },
  { id: 'd2-wineventlog', why: 'RDP de jsilva vindo do pool VPN, a partir de uma máquina chamada DESKTOP-9QX2T1L, em uma estação que não é dele.' },
  { id: 'd2-falcon-processtree', why: 'Árvore de processos de reconhecimento feita por mãos humanas (whoami, nltest, AdFind, SharpHound).' },
  { id: 'd2-anydesk-politica', why: 'Mostra que AnyDesk não é homologado na Logística.' },
  { id: 'd2-msp-janela', why: 'Explica por que a janela do MSP não cobre o AnyDesk nem a conta jsilva.' },
  { id: 'd3-kerberos', why: 'Rajada de tickets RC4 e logon de admin vindo de uma estação incomum.' },
  { id: 'd3-egress', why: 'Saída de 48 GB para um destino nunca visto, ao lado do backup legítimo para a nuvem.' },
  { id: 'd3-splunk-hunt', why: 'Origens RDP raras e horários incomuns do admin.' },
  { id: 'd4-gpo', why: 'ScheduledTasks.xml revela o horário da detonação (07/11 03:00).' },
];

const GENERIC_Q = [
  'Qual era o sinal mais fraco que levou ao atacante real? Quem o viu primeiro e quando?',
  'Que informação a equipe teria precisado para agir um dia antes? Qual log ou pergunta faltou?',
  'Como a equipe separou ruído (Nessus, SCCM, MSP, pentest) de atividade maliciosa?',
];
const QUESTIONS = {
  'path-early-eviction': ['Que pistas levaram a equipe a desconfiar de jsilva logo no início, com o alerta do minerador gritando mais alto?', 'O que mudaria se a regra automática de VPN não tivesse fechado a offense 1023?', 'Que controles preventivos (MFA resistente a roubo de sessão, patch, kill de sessões) evitariam o caso desde o começo?'],
  'path-pre-destruction': ['A exfiltração já tinha ocorrido: como estimar volume e categorias de dados para a ANPD?', 'Por que a equipe só chegou ao pivô no Dia 3? Que sinal do Dia 2 foi subestimado?', 'Que decisões de contenção foram simultâneas e quais foram em sequência?'],
  'path-pre-detonation': ['O que a equipe perdeu por agir só no Dia 4 (backups, dados)? O que teria sido possível recuperar?', 'Como a equipe descobriu a GPO e o horário da detonação? Quem poderia ter feito isso antes?', 'Qual é o plano de recuperação sem backups locais?'],
  'path-shutdown': ['Qual foi o gatilho para desligar tudo? Que informação faltou para uma contenção cirúrgica?', 'Quanto custa uma hora parada em comparação com isolar só o pivô e as contas?', 'O que acontece quando os servidores forem religados com a GPO ainda no AD?'],
  'path-closed-miner': ['O que levou a equipe a considerar o incidente encerrado? Que critério de encerramento é adequado?', 'Quais offenses continuavam abertas? Por que ninguém olhou para elas?', 'Como evitar o viés de tratar o alerta mais barulhento como o incidente inteiro?'],
  'path-edr-partial': ['A prevenção do EDR bloqueou quase tudo: por que ela estava desligada nas estações da Logística?', 'Por que manter a GPO apesar de saber do horário da detonação?', 'O que sobra de risco com o atacante ainda ativo?'],
  'path-gpo-reentry': ['Por que remover o artefato não bastou? O que a equipe não cortou?', 'Como validar que o acesso do atacante foi mesmo removido antes de relaxar?', 'Que monitoramento pegaria a recriação da GPO?'],
  'path-no-containment': ['Quais foram os principais obstáculos para agir: falta de pistas, de decisão ou de autorização?', 'Que decisões simples (isolar uma estação, encerrar sessões) teriam mudado o resultado?', 'Como o plano de resposta deveria prever autorização rápida de contenção em período de pico?'],
};

// As duas trilhas do cenário: o minerador (distração barulhenta) e o afiliado de ransomware (ameaça real).
const TRAILS = {
  miner: [{ a: 'isolate_host', t: 'jenkins' }, { a: 'remediate_vuln', t: 'jenkins|log4j' }, { a: 'block_ip', t: '192.0.2.88|192.0.2.60' }],
  ransom: [{ a: 'isolate_host', t: PIVOT }, { a: 'disable_account', t: 'jsilva|rcosta|svc_backup' }, { a: 'kill_vpn_sessions' }, { a: 'remove_remote_tool', t: 'anydesk|0231' },
    { a: 'remove_gpo' }, { a: 'block_ip', t: '198.51.100.77|198.51.100.200|192.0.2.45' }, { a: 'protect_backups' }, { a: 'reset_krbtgt' }, { a: 'patch_netscaler' }, { a: 'enable_edr_prevention' }],
};
const PROFILES = {
  'miner-only': { label: 'Parou no minerador', tone: 'bad', text: 'Tratou o minerador e não agiu contra o ransomware. É o padrão que o exercício quer revelar: o alerta mais barulhento foi tratado como o incidente inteiro.' },
  'miner-then-ransom': { label: 'Tratou o minerador e continuou', tone: 'warn', text: 'Resolveu o minerador primeiro e depois seguiu para a ameaça real. Bom instinto de não encerrar o caso, mas o minerador custou tempo.' },
  'ransom-first': { label: 'Foi à ameaça real primeiro', tone: 'ok', text: 'Agiu contra o ransomware antes de tratar o minerador (ou sem tratá-lo). Separou o ruído do sinal.' },
  'ransom-only': { label: 'Foi direto ao ransomware', tone: 'ok', text: 'Ignorou o minerador e foi direto à ameaça real. Cuidado: o minerador continua ativo e precisa ser erradicado depois.' },
  none: { label: 'Nenhuma contenção', tone: 'bad', text: 'Não agiu contra nenhuma das duas trilhas.' },
};

module.exports = { DAYS, EVENTS, ASSESS, CLUES, GENERIC_Q, QUESTIONS, TRAILS, PROFILES };
