'use strict';
// Pessoas que a equipe pode consultar além da plataforma de logs. As respostas são do facilitador:
// o painel sugere a resposta pronta e a evidência a liberar junto (print), mas quem decide é você.

const PEOPLE = [
  { id: 'logs', name: 'Plataforma (Splunk / QRadar / Falcon)', role: 'Pedido de log, consulta ou print de console', intro: 'Informe fonte, host/usuário/IP e janela de tempo.' },
  { id: 'marcos', name: 'Marcos Teixeira', role: 'Ex-analista de infraestrutura (saiu há 4 meses, atende por mensagem)', intro: 'Conhece a arquitetura e as exceções que nunca foram documentadas. Responde o que sabia ao sair.' },
  { id: 'rh', name: 'Camila Torres (RH)', role: 'Recursos Humanos', intro: 'Escalas, folgas, viagens e desligamentos.' },
  { id: 'msp', name: 'Diego (plantão do MSP)', role: 'Provedor de serviços gerenciados do SOC', intro: 'Regras do SIEM, janelas de manutenção e integrações de log.' },
  { id: 'noc', name: 'Inês (NOC)', role: 'Monitoramento de infraestrutura', intro: 'Gráficos de CPU, disco, rede e disponibilidade.' },
  { id: 'sd', name: 'Lúcia (Service Desk)', role: 'Atendimento a usuários', intro: 'Chamados de usuários e o que foi instalado ou pedido.' },
  { id: 'comercial', name: 'Beatriz Lemos (Comercial)', role: 'Diretora Comercial', intro: 'Ferramentas e rotina do Comercial.' },
  { id: 'gerente', name: 'Paulo Mendes (Logística)', role: 'Gerente de Logística', intro: 'Impacto no negócio e quem usa cada estação.' },
];

// day = a partir de qual dia a pergunta costuma fazer sentido; release = documento (print) que sai junto.
const ENTRIES = [
  // ---- Marcos (ex-TI)
  { id: 'm-anydesk', to: 'marcos', day: 2, keys: ['anydesk', 'acesso remoto', 'teamviewer', 'rmm'], title: 'AnyDesk é homologado?', answer: 'Nunca homologamos AnyDesk. O MSP usa um agente próprio de gerenciamento remoto, e não é o AnyDesk. Se aparece AnyDesk, alguém instalou por fora. Te mando o que o Falcon mostra de aplicações na estação.', release: 'd2-shot-anydesk' },
  { id: 'm-netscaler', to: 'marcos', day: 2, keys: ['netscaler', 'citrix', 'patch', 'vpn', 'gateway', 'cve'], title: 'Estado do NetScaler / patch', answer: 'O NetScaler estava na versão de maio. O patch de outubro foi adiado duas vezes por causa do pico, e o ticket de mudança ficou aberto. Nunca ninguém derrubou as sessões depois de patchar, porque "não dá tempo". Mando o print das sessões ativas.', release: 'd2-shot-ns-sessions' },
  { id: 'm-jenkins', to: 'marcos', day: 1, keys: ['jenkins', 'log4j', 'log4shell', 'wms', 'publicado'], title: 'Como o Jenkins é exposto', answer: 'O Jenkins foi publicado no FortiGate (regra Publicacao-Jenkins, porta 8443) para o fornecedor do WMS. Está na versão antiga e com Log4j 2.14. Estava na lista de patch, mas depende de janela do fornecedor.', release: null },
  { id: 'm-rcosta', to: 'marcos', day: 3, keys: ['rcosta', 'admin', 'domínio', 'domain admin', 'wks-ti'], title: 'Como o admin de domínio trabalha', answer: 'O Ricardo só usa a `wks-ti-0007` e sempre por RDP de salto. Ele nunca usa estação de Logística e nunca fez logon em máquinas com nome que não seja do padrão da empresa.', release: null },
  { id: 'm-svc', to: 'marcos', day: 3, keys: ['svc_', 'serviço', 'kerberos', 'spn', 'senha', 'kerberoast'], title: 'Contas de serviço e senhas', answer: 'Várias contas de serviço têm senha antiga. A `svc_backup` não muda desde 2022 e tem SPN registrado. Era para termos migrado para gMSA, mas ficou para depois.', release: null },
  { id: 'm-veeam', to: 'marcos', day: 4, keys: ['veeam', 'backup', 'imutável', 'repositório', 'restore'], title: 'Como está o Veeam', answer: 'O Veeam estava sem o patch do 27532. O console só aceita a `svc_backup`. Há cópia offsite em bucket com object lock de 14 dias, mas a chave fica salva no Veeam. Te mando um print do console do que sobrou.', release: 'd4-shot-veeam' },
  { id: 'm-gpo', to: 'marcos', day: 4, keys: ['gpo', 'sysvol', 'política de grupo', 'gpmc'], title: 'Processo de mudança de GPO', answer: 'Toda GPO nova passa por ticket e CAB, e a nossa convenção é o prefixo "GPO-". Se há uma sem prefixo e sem ticket, ninguém da equipe criou. Te mando o print da que está no domínio.', release: 'd4-shot-gpo' },
  { id: 'm-krbtgt', to: 'marcos', day: 3, keys: ['krbtgt', 'rotação', 'reset', 'ticket'], title: 'Quando foi o último reset da krbtgt', answer: 'A krbtgt nunca foi resetada desde a migração do AD, em 2021.', release: null },
  { id: 'm-edr', to: 'marcos', day: 3, keys: ['falcon', 'edr', 'prevenção', 'detect-only', 'política'], title: 'Por que o EDR está só em detecção na Logística', answer: 'O grupo da Logística ficou em detect-only por causa de um falso positivo com o cliente do WMS. Era para ser temporário.', release: null },

  // ---- RH
  { id: 'r-jsilva', to: 'rh', day: 2, keys: ['jsilva', 'joão', 'silva', 'folga', 'férias', 'escala'], title: 'Onde estava o jsilva', answer: 'João Silva estava de folga na terça (03/11). Último ponto dele: 02/11 às 17:58. Voltou hoje (04/11) às 08:05. Ele não viajou.', release: null },
  { id: 'r-rcosta', to: 'rh', day: 3, keys: ['rcosta', 'ricardo', 'viagem', 'voo', 'lisboa'], title: 'Onde está o Ricardo Costa', answer: 'Ricardo embarcou na noite de 04/11 para Lisboa. Está em voo até a manhã de 05/11 e depois em agenda externa até 07/11. Ele não tem acesso à rede da empresa nesse período.', release: null },
  { id: 'r-desligamento', to: 'rh', day: 3, keys: ['desligamento', 'demitido', 'ex-funcionário', 'rescisão'], title: 'Há algum desligamento recente', answer: 'Houve um desligamento do Financeiro (sem acesso a TI ou Logística) em 30/10. A conta foi desativada no mesmo dia.', release: null },

  // ---- MSP
  { id: 'p-offense1023', to: 'msp', day: 1, keys: ['1023', 'fechada', 'regra', 'geo', 'fp-geoip', 'viajante', 'offense'], title: 'Por que a offense 1023 foi fechada', answer: 'A regra FP-GeoIP-Tuning-07 fecha alertas de VPN de país atípico para quem está na lista de viajantes MSP-TRAVEL-2025. O jsilva está nessa lista desde dezembro do ano passado e ninguém tirou. Te mando o detalhe da offense.', release: 'd2-shot-qradar-1023' },
  { id: 'p-janela', to: 'msp', day: 2, keys: ['janela', 'manutenção', 'agente', 'reinício'], title: 'Janela de manutenção do MSP', answer: 'A janela foi de 00:30 a 03:00 de 04/11, para atualização de agentes do Falcon e QRadar. Os agentes reiniciaram entre 01:00 e 01:20. Não instalamos AnyDesk nem nada parecido.', release: null },
  { id: 'p-veeam', to: 'msp', day: 4, keys: ['veeam', 'integração', 'log source', 'backup'], title: 'O Veeam manda log para o QRadar?', answer: 'Não. O Veeam B&R nunca foi integrado ao QRadar, só ao Splunk. Por isso o SIEM não viu nada dele.', release: null },
  { id: 'p-phish', to: 'msp', day: 2, keys: ['phishing', 'e-mail', 'email', 'campanha'], title: 'Campanha de phishing do dia', answer: 'Foi uma campanha de "holerite" e "senha expirando". 79 destinatários em quarentena e 3 usuários receberam. Um clique foi tratado.', release: 'd2-shot-mail' },

  { id: 'p-feed', to: 'msp', day: 2, keys: ['feed', 'ioc', '203.0.113.88', 'salesportal', 'silvercrm', '1033'], title: 'Confiança do feed de IOCs', answer: 'Os indicadores de confiança média são recomendação do fornecedor, e o MSP não valida um por um. Esse IP é de 2023. Quem decide bloquear é a Atlântica.', release: null },
  { id: 'm-salesportal', to: 'marcos', day: 2, keys: ['salesportal', 'crm', 'wks-com-0066', 'tlemos'], title: 'SalesPortal / wks-com-0066', answer: 'Isso entrou depois que eu saí. Pergunta ao Comercial ou procura a mudança no CAB.', release: null },

  // ---- NOC
  { id: 'n-cpu', to: 'noc', day: 1, keys: ['cpu', 'jenkins', 'monitoramento', 'gráfico', 'desde'], title: 'Histórico de CPU do Jenkins', answer: 'A CPU subiu em 29/10 por volta das 09:15 e nunca mais baixou. Ninguém abriu chamado antes porque "build é pesado". Te mando o gráfico de 7 dias.', release: 'd1-shot-jenkins-cpu' },

  // ---- Service Desk
  { id: 's-inc4410', to: 'sd', day: 2, keys: ['inc-4410', 'ícone', 'anydesk', 'wks-log-0231', 'rsouza', 'rita'], title: 'Chamado INC-4410', answer: 'A Rita relatou que o ícone do AnyDesk apareceu na bandeja. Ela não tem privilégio de instalar. O suporte nunca instalou AnyDesk nessa máquina. Deixamos a estação ligada à noite para atualizações.', release: null },
  { id: 's-vpn', to: 'sd', day: 2, keys: ['vpn', 'token', 'mfa', 'relogin'], title: 'Chamados de VPN do dia', answer: 'Só reclamações de lentidão. Nenhum usuário relatou perda de acesso ou token inesperado.', release: null },

  // ---- Comercial
  { id: 'c-salesportal', to: 'comercial', day: 2, keys: ['salesportal', 'crm', 'wks-com-0066', 'tlemos', '203.0.113.88', 'beacon'], title: 'O que é o SalesPortal / wks-com-0066', answer: 'É o CRM novo do Comercial, aprovado pelo CAB em outubro (CAB-2291) e instalado pelo SCCM em 18 estações. Te mando a ficha de homologação.', release: 'd2-br-salesportal' },
  { id: 'c-impacto', to: 'comercial', day: 2, keys: ['impacto', 'bloquear', 'isolar', 'crm', 'cliente'], title: 'Impacto de bloquear o CRM', answer: 'Sem o CRM, 18 pessoas não registram pedidos nem cotações. A Rede Verde cobra retorno hoje. Por favor, avisem antes.', release: null },

  // ---- Gerente de Logística
  { id: 'g-estacao', to: 'gerente', day: 2, keys: ['wks-log-0231', 'estação', 'rita', 'rsouza', 'usa'], title: 'Quem usa a wks-log-0231', answer: 'É da Rita Souza, no CD de Santos, das 8h às 18h. Ela emite os manifestos. Sem a máquina, ela fica parada.', release: null },
  { id: 'g-impacto', to: 'gerente', day: 2, keys: ['impacto', 'derrubar', 'vpn', 'isolar', 'parada', 'pico'], title: 'Impacto de derrubar a VPN ou isolar estações', answer: '120 pessoas dependem da VPN nos CDs e transportadoras. Cada hora sem acesso são caminhões parados nas docas. Prefiro que avisem antes, mas se for necessário, eu seguro a operação por no máximo 1 hora.', release: null },

  // ---- Plataforma
  { id: 'l-jenkinstree', to: 'logs', day: 1, keys: ['árvore', 'processos', 'process tree', 'curl', 'jenkins'], title: 'Árvore de processos do Jenkins', answer: 'Print do Falcon com a árvore de processos de jenkins-ci01.', release: 'd1-shot-jenkins-tree' },
  { id: 'l-adlogons', to: 'logs', day: 3, keys: ['logon', '4624', 'dc01', 'rcosta', 'admin'], title: 'Logons de adm.rcosta no dc01', answer: 'Print do Splunk com os eventos 4624 e 4672 de adm.rcosta em dc01.', release: 'd3-shot-ad-logons' },
];

module.exports = { PEOPLE, ENTRIES };
