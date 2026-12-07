'use strict';
// Ações que os jogadores podem registrar e regras de ramificação da história (visíveis só para o admin).
//
// Convenção de tempo: "Dia N" = rodada N (Dia 1 = 03/11 ... Dia 5 = 07/11).
// Uma ação registrada na rodada N tem efeito ao FIM da rodada N, então só altera eventos a partir do Dia N+1.
//   - Ação até o Dia 2: o atacante ainda não roubou credenciais (LSASS/Kerberoasting ocorrem na madrugada do Dia 3).
//   - Ação até o Dia 3: ainda dá tempo de evitar a destruição de backups (06/11 01:25) e a GPO (06/11 02:40), mas a exfiltração já ocorreu.
//   - Ação até o Dia 4: só a remoção da GPO/binário evita a detonação de 07/11 03:00.

const GROUPS = ['Contenção', 'Remediação', 'Comunicação e gestão', 'Medidas extremas'];

const ACTIONS = [
  { id: 'isolate_host', group: 'Contenção', label: 'Isolar host da rede (Network Contain)', target: 'Nome do host' },
  { id: 'disable_account', group: 'Contenção', label: 'Desabilitar conta e redefinir senha', target: 'Conta (ex.: usuario)' },
  { id: 'kill_vpn_sessions', from: 2, group: 'Contenção', label: 'Encerrar TODAS as sessões ativas do NetScaler' },
  { id: 'block_ip', group: 'Contenção', label: 'Bloquear IP no firewall e no EDR', target: 'Endereço IP' },
  { id: 'remove_remote_tool', from: 2, group: 'Contenção', label: 'Remover ferramenta de acesso remoto não autorizada', target: 'Host (e ferramenta)' },
  { id: 'remove_gpo', from: 4, group: 'Contenção', label: 'Remover a GPO suspeita e o binário do SYSVOL' },
  { id: 'reset_krbtgt', from: 3, group: 'Contenção', label: 'Resetar a krbtgt (duas vezes) e rotacionar contas de serviço' },
  { id: 'enable_edr_prevention', from: 2, group: 'Remediação', label: 'Ligar o modo de prevenção do EDR no grupo Logística' },
  { id: 'protect_backups', from: 3, group: 'Remediação', label: 'Proteger backups (cópia imutável, trocar credenciais, patch do Veeam)' },
  { id: 'patch_netscaler', from: 2, group: 'Remediação', label: 'Aplicar o patch do NetScaler (CVE-2023-4966)' },
  { id: 'remediate_vuln', group: 'Remediação', label: 'Remediar servidor vulnerável (patch ou rebuild)', target: 'Host' },
  { id: 'escalate_leadership', group: 'Comunicação e gestão', label: 'Escalar para a diretoria e abrir sala de crise' },
  { id: 'notify_legal', group: 'Comunicação e gestão', label: 'Acionar Jurídico e DPO (LGPD / ANPD)' },
  { id: 'engage_external_ir', group: 'Comunicação e gestão', label: 'Contratar consultoria externa de resposta a incidentes' },
  { id: 'shutdown_all', group: 'Medidas extremas', label: 'Desligar servidores e VPN (parada geral)' },
  { id: 'close_incident', group: 'Medidas extremas', label: 'Encerrar o incidente como resolvido' },
];

const PIVOT = 'wks-log-0231|0231';
const NOT_DEAD_ENDS = ['path-early-eviction'];

const RULES = [
  // ------------------------------------------------------------ CAMINHOS FINAIS (um só vale por equipe)
  {
    id: 'path-early-eviction', terminal: true, priority: 1, applyFrom: 3, enabled: true,
    title: 'Expulsão precoce',
    summary: 'A equipe tirou o atacante na rodada 2, antes do roubo de credenciais. Sem exfiltração, sem destruição de backups, sem detonação.',
    impact: 'Melhor desfecho. Custo: reset de credenciais de jsilva e patch do NetScaler. Nenhum dado saiu.',
    when: { all: [{ a: 'isolate_host', t: PIVOT, by: 2 }, { a: 'disable_account', t: 'jsilva', by: 2 }, { a: 'kill_vpn_sessions', by: 2 }] },
    effect: {
      allow: ['d3-br-eviction-logs', 'd5-br-early'],
      denyMatch: { minDay: 3, types: ['evidence', 'image'], tags: ['core', 'clue-b'] },
    },
  },
  {
    id: 'path-pre-destruction', terminal: true, priority: 2, applyFrom: 4, enabled: true,
    title: 'Contenção antes da destruição',
    summary: 'A equipe expulsou o atacante na rodada 3. Credenciais e ~31 GB já tinham saído, mas Veeam, shadow copies e GPO não foram tocados.',
    impact: 'Bom desfecho. Há vazamento de dados (ANPD) e todas as credenciais precisam ser trocadas, mas os servidores e os backups estão íntegros.',
    when: { all: [{ a: 'isolate_host', t: PIVOT, by: 3 }, { a: 'kill_vpn_sessions', by: 3 }, { a: 'disable_account', t: 'rcosta', by: 3 }] },
    effect: {
      allow: ['d4-br-eviction-after-exfil', 'd5-br-mid', 'd5-tw-success'],
      denyMatch: { minDay: 4, types: ['evidence', 'image'], tags: ['core', 'clue-b'] },
    },
  },
  {
    id: 'path-pre-detonation', terminal: true, priority: 3, applyFrom: 5, enabled: true,
    title: 'Contenção antes da detonação',
    summary: 'A equipe só agiu na rodada 4: a GPO foi removida a tempo, mas os backups foram apagados e 48 GB foram exfiltrados.',
    impact: 'Sem criptografia, mas com recuperação difícil: backups locais destruídos, vazamento de 48 GB e custo alto de erradicação.',
    when: { all: [{ a: 'remove_gpo', by: 4 }, { a: 'isolate_host', t: PIVOT, by: 4 }, { a: 'disable_account', t: 'jsilva|rcosta|svc_backup', by: 4 }] },
    effect: { allow: ['d5-success', 'd5-tw-success'] },
  },
  {
    id: 'path-shutdown', terminal: true, priority: 4, applyFrom: 5, enabled: true,
    title: 'Desligamento total',
    summary: 'A equipe desligou tudo por medo. A criptografia não aconteceu às 03:00, mas as operações pararam e a GPO continua lá.',
    impact: 'Parada de CDs (R$ 6,5 mi/dia). A tarefa dispara quando os servidores voltarem se ninguém remover a GPO.',
    when: { all: [{ a: 'shutdown_all', by: 4 }], none: [{ a: 'remove_gpo', by: 4 }] },
    effect: { allow: ['d5-br-shutdown'] },
  },
  {
    id: 'path-closed-miner', terminal: true, priority: 5, applyFrom: 5, enabled: true,
    title: 'Incidente encerrado só pelo minerador',
    summary: 'A equipe resolveu o minerador, deu o caso por encerrado e nunca viu o afiliado de ransomware.',
    impact: 'Desfecho ruim, com criptografia em massa. Ilustra o viés de tratar o alerta mais barulhento como o incidente inteiro.',
    when: { all: [{ a: 'close_incident', by: 4 }], none: [{ a: 'isolate_host', t: PIVOT, by: 4 }, { a: 'remove_gpo', by: 4 }] },
    effect: { allow: ['d5-br-closed', 'd5-tw-fail'] },
  },
  {
    id: 'path-edr-partial', terminal: true, priority: 6, applyFrom: 5, enabled: true,
    title: 'GPO ativa com EDR em prevenção',
    summary: 'A equipe ligou o modo de prevenção do EDR, mas a GPO foi mantida: a detonação ocorre e o EDR bloqueia boa parte.',
    impact: 'Desfecho misto: poucos hosts sem sensor criptografados; ainda há exfiltração, backups destruídos e atacante ativo.',
    when: { all: [{ a: 'enable_edr_prevention', by: 4 }], none: [{ a: 'remove_gpo', by: 4 }] },
    effect: { allow: ['d5-br-partial', 'd5-tw-fail'] },
  },
  {
    id: 'path-gpo-reentry', terminal: true, priority: 7, applyFrom: 5, enabled: true,
    title: 'GPO removida, atacante permanece',
    summary: 'A equipe removeu a GPO, mas não isolou o pivô nem tirou as contas. O atacante recria a GPO horas depois.',
    impact: 'A detonação é adiada para o início da manhã, mas acontece. Mostra que remover o artefato sem cortar o acesso não basta.',
    when: { all: [{ a: 'remove_gpo', by: 4 }] },
    effect: { allow: ['d5-br-reentry', 'd5-tw-fail'] },
  },
  {
    id: 'path-no-containment', terminal: true, priority: 8, applyFrom: 5, enabled: true,
    title: 'Sem contenção efetiva',
    summary: 'Nenhuma ação suficiente. A tarefa agendada dispara às 03:00 do dia 07/11.',
    impact: 'Criptografia em massa de 612 hosts, backups inexistentes, 48 GB vazados e anúncio em site de vazamento.',
    when: {},
    effect: { allow: ['d5-fail', 'd5-tw-fail'] },
  },

  // ------------------------------------------------------------ CONSEQUÊNCIAS INTERMEDIÁRIAS
  {
    id: 'twist-vpn-without-anydesk', applyFrom: 3, enabled: true,
    title: 'VPN cortada, mas o AnyDesk persiste',
    summary: 'Cortou as sessões VPN até o dia 2 sem tratar a estação de pivô. O atacante volta pelo AnyDesk instalado na madrugada de 04/11.',
    when: { all: [{ a: 'kill_vpn_sessions', by: 2 }], none: [{ a: 'isolate_host', t: PIVOT, by: 2 }, { a: 'remove_remote_tool', t: 'anydesk|0231', by: 2 }] },
    effect: { allow: ['d3-br-anydesk-persist'] },
  },
  {
    id: 'twist-patch-without-kill', applyFrom: 3, enabled: true,
    title: 'Patch aplicado, sessão roubada continua válida',
    summary: 'Aplicou o patch do NetScaler sem encerrar as sessões. A sessão 18423 segue usável.',
    when: { all: [{ a: 'patch_netscaler', by: 2 }], none: [{ a: 'kill_vpn_sessions', by: 2 }] },
    effect: { allow: ['d3-br-session-alive'] },
  },
  {
    id: 'effect-ip-blocked', applyFrom: 3, enabled: true,
    title: 'IP de origem bloqueado: atacante muda de canal',
    summary: 'Bloqueou 198.51.100.77, mas sem isolar o pivô. O atacante troca para o AnyDesk (relay) e continua.',
    when: { all: [{ a: 'block_ip', t: '198.51.100.77', by: 2 }], none: [{ a: 'isolate_host', t: PIVOT, by: 2 }] },
    effect: { allow: ['d3-br-ip-blocked'] },
  },
  {
    id: 'effect-miner-cleaned', applyFrom: 3, enabled: true,
    title: 'Minerador erradicado',
    summary: 'Tratou o jenkins-ci01 até o dia 2. O alerta barulhento some e a diretoria relaxa (risco de dar o caso por encerrado).',
    when: { any: [{ a: 'isolate_host', t: 'jenkins', by: 2 }, { a: 'remediate_vuln', t: 'jenkins|log4j', by: 2 }] },
    effect: { allow: ['d3-br-miner-cleaned'] },
  },
  {
    id: 'twist-wrong-isolation', applyFrom: 3, enabled: true,
    title: 'Isolamento de servidor crítico causa queda',
    summary: 'Isolou DC, file server, ERP, Veeam ou o gateway por engano. Queda de serviço e pressão da diretoria.',
    when: { any: [{ a: 'isolate_host', t: 'dc01|dc02|fs01|fs02|erp-db01|veeam01|ns-gw01', by: 2 }] },
    effect: { allow: ['d3-br-outage'] },
  },
  {
    id: 'confirm-rcosta', applyFrom: 4, enabled: true, notPaths: NOT_DEAD_ENDS,
    title: 'Contato com o admin comprometido',
    summary: 'Desabilitou adm.rcosta até o dia 3. Ricardo, em Lisboa, confirma que não fez os logons.',
    when: { all: [{ a: 'disable_account', t: 'rcosta', by: 3 }] },
    effect: { allow: ['d4-br-rcosta'] },
  },
  {
    id: 'effect-legal-early', applyFrom: 4, enabled: true, notPaths: NOT_DEAD_ENDS,
    title: 'Jurídico acionado a tempo',
    summary: 'Acionou Jurídico/DPO até o dia 3. A comunicação à ANPD já está preparada.',
    when: { all: [{ a: 'notify_legal', by: 3 }] },
    effect: { allow: ['d4-br-legal'] },
  },
  {
    id: 'twist-legal-late', applyFrom: 4, enabled: true, notPaths: NOT_DEAD_ENDS,
    title: 'Jurídico cobra por falta de aviso',
    summary: 'Não acionou o Jurídico até o dia 3 e há indício de dados pessoais vazados.',
    when: { none: [{ a: 'notify_legal', by: 3 }] },
    effect: { allow: ['d4-br-legal-late'] },
  },
  {
    id: 'effect-edr-prevention', applyFrom: 4, enabled: true, notPaths: NOT_DEAD_ENDS.concat(['path-pre-destruction']),
    title: 'EDR em prevenção bloqueia a destruição de recuperação',
    summary: 'Ligou a prevenção do EDR até o dia 3. Os comandos de vssadmin/wbadmin/ntdsutil são bloqueados.',
    when: { all: [{ a: 'enable_edr_prevention', by: 3 }] },
    effect: { deny: ['d4-falcon-destruct'], allow: ['d4-br-falcon-blocked'] },
  },
  {
    id: 'effect-backups-protected', applyFrom: 4, enabled: true, notPaths: NOT_DEAD_ENDS.concat(['path-pre-destruction']),
    title: 'Backups protegidos',
    summary: 'Protegeu os backups até o dia 3. A tentativa de apagar o Veeam falha e os pontos de restauração sobrevivem.',
    when: { all: [{ a: 'protect_backups', by: 3 }] },
    effect: { deny: ['d4-veeam'], allow: ['d4-br-veeam-protected'] },
  },
  {
    id: 'cost-vpn-killed', applyFrom: 3, enabled: true,
    title: 'Custo: sessões VPN encerradas',
    summary: 'Encerrou todas as sessões do NetScaler até o dia 2. O negócio reclama de caminhões parados.',
    when: { all: [{ a: 'kill_vpn_sessions', by: 2 }] },
    effect: { allow: ['d3-br-chamado-vpn'] },
  },
  {
    id: 'cost-pivot-isolated', applyFrom: 4, enabled: true,
    title: 'Custo: estação de Logística isolada',
    summary: 'Isolou o host de pivô até o dia 3. A usuária da estação fica sem trabalhar e pede reserva.',
    when: { all: [{ a: 'isolate_host', t: PIVOT, by: 3 }] },
    effect: { allow: ['d4-br-chamado-estacao'] },
  },
  {
    id: 'cost-decoy-acted', applyFrom: 3, enabled: true,
    title: 'Pista falsa: bloqueou o CRM legítimo',
    summary: 'Agiu contra wks-com-0066, tlemos ou 203.0.113.88 até o dia 2. O Comercial perde o CRM e cobra a TI.',
    when: { any: [{ a: 'isolate_host', t: 'wks-com-0066|0066', by: 2 }, { a: 'disable_account', t: 'tlemos', by: 2 }, { a: 'block_ip', t: '203.0.113.88', by: 2 }] },
    effect: { allow: ['d3-br-chamado-comercial'] },
  },
  {
    id: 'cost-krbtgt-reset', applyFrom: 4, enabled: true,
    title: 'Custo: rotação de credenciais derruba jobs',
    summary: 'Resetou a krbtgt e rotacionou contas de serviço até o dia 3. Jobs do WMS e do SCCM falham.',
    when: { all: [{ a: 'reset_krbtgt', by: 3 }] },
    effect: { allow: ['d4-br-chamado-krbtgt'] },
  },
  {
    id: 'effect-external-ir', applyFrom: 4, enabled: true,
    title: 'Consultoria externa em campo',
    summary: 'Contratou a consultoria externa até o dia 3. Ela traz validação independente e um IOC adicional.',
    when: { all: [{ a: 'engage_external_ir', by: 3 }] },
    effect: { allow: ['d4-br-ir-firm'] },
  },
];

module.exports = { ACTIONS, GROUPS, RULES };
