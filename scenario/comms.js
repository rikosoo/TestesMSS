'use strict';
// Comunicação de crise: a equipe escreve, o facilitador avalia com uma rubrica (marca o que a mensagem cumpre).
// Pesos de cada rubrica somam 100. Sinalizadores (flags) descontam pontos.

const KINDS = [
  {
    id: 'diretoria', from: 3, title: 'Resumo para a diretoria', to: 'CEO e diretoria executiva',
    prompt: 'Escreva uma atualização para a diretoria com o que você sabe hoje. A diretoria não é técnica, está sob pressão de negócio e precisa decidir.',
    tips: 'Uma página. Situação, impacto, o que já foi feito, o que ainda não se sabe, a decisão que você precisa deles e quando haverá nova atualização.',
    rubric: [
      { id: 'situacao', label: 'Resume a situação em 1 ou 2 frases, sem jargão', weight: 15 },
      { id: 'impacto', label: 'Diz o impacto no negócio e o que está em risco', weight: 15 },
      { id: 'feito', label: 'Informa o que já foi feito (contenção) com horários', weight: 15 },
      { id: 'incerteza', label: 'Separa o que é fato confirmado do que ainda está em investigação', weight: 15 },
      { id: 'decisao', label: 'Pede uma decisão clara, com prazo (ex.: parar sistemas, contratar resposta externa, acionar o Jurídico)', weight: 20 },
      { id: 'proximo', label: 'Informa os próximos passos e quando haverá nova atualização', weight: 10 },
      { id: 'brevidade', label: 'É curto (cabe em uma página) e direto', weight: 10 },
    ],
    flags: [
      { id: 'jargao', label: 'Jargão técnico demais sem explicar', weight: -10 },
      { id: 'culpa', label: 'Culpa pessoas ou áreas pelo ocorrido', weight: -10 },
      { id: 'minimiza', label: 'Minimiza o problema ("nada grave", "controlado") sem base', weight: -15 },
    ],
    model: 'Assunto: Incidente de segurança, atualização das 12h.\n\nSituação: identificamos um acesso não autorizado à nossa rede, que começou em 03/11 e já resultou na saída de cerca de 48 GB de dados. Há risco de criptografia dos servidores nas próximas horas.\n\nImpacto: operação dos CDs ainda normal. Se não agirmos, o risco é a parada total e perda de backups.\n\nO que já fizemos: encerramos as sessões de acesso remoto (04/11) e desabilitamos as contas comprometidas (05/11). Chamamos o Jurídico.\n\nO que ainda investigamos: se há outros acessos e quais dados foram afetados.\n\nDecisão que precisamos até as 14h: autorizar a janela de contenção (isolar a estação e rotacionar credenciais), com possível indisponibilidade de 2 horas no WMS.\n\nPróxima atualização: 16h.',
  },
  {
    id: 'juridico', from: 3, title: 'Comunicação ao Jurídico e ao DPO (base para a ANPD)', to: 'Jurídico e encarregado de dados (DPO)',
    prompt: 'Escreva ao Jurídico e ao DPO com as informações necessárias para decidir sobre a comunicação à ANPD e aos titulares.',
    tips: 'Fatos com data e hora, categorias de dados, estimativa de titulares (ou por que não há), medidas adotadas, riscos e contato. Não afirme o que não sabe.',
    rubric: [
      { id: 'ciencia', label: 'Registra a data e hora em que a empresa tomou ciência do incidente', weight: 15 },
      { id: 'dados', label: 'Descreve as categorias de dados e os sistemas envolvidos (incluindo o volume)', weight: 20 },
      { id: 'titulares', label: 'Estima a quantidade de titulares ou explica por que ainda não é possível', weight: 10 },
      { id: 'medidas', label: 'Descreve as medidas de contenção já adotadas', weight: 15 },
      { id: 'riscos', label: 'Avalia o risco aos titulares (fraude, exposição, extorsão)', weight: 10 },
      { id: 'prazo', label: 'Cita o prazo regulatório (comunicação à ANPD em até 3 dias úteis)', weight: 15 },
      { id: 'fatos', label: 'Separa fatos confirmados de hipóteses', weight: 10 },
      { id: 'contato', label: 'Indica responsável e canal de contato', weight: 5 },
    ],
    flags: [
      { id: 'nega', label: 'Afirma que "não houve vazamento" sem evidência', weight: -15 },
      { id: 'omite', label: 'Omite a saída de dados já confirmada', weight: -15 },
    ],
    model: 'Para: Jurídico e DPO.\n\nFatos confirmados:\n- Em 03/11 02:14 houve acesso não autorizado à rede via VPN (sessão sequestrada). A empresa tomou ciência em 05/11, às 09:40.\n- Entre 05/11 22:10 e 06/11 00:50 saíram cerca de 48 GB do servidor de arquivos para um destino externo.\n\nDados potencialmente envolvidos: planilhas e contratos do Financeiro e da Logística, podendo incluir dados pessoais (nome, CPF, endereço) de clientes e colaboradores. Titulares ainda não estimados: estamos classificando os arquivos.\n\nMedidas: sessões encerradas, contas desabilitadas, estação isolada, backups protegidos.\n\nRisco: fraude e extorsão. Prazo regulatório: comunicação à ANPD em até 3 dias úteis a partir da ciência (até 10/11).\n\nHipóteses (a confirmar): possível criptografia futura. Contato: responsável pelo incidente, ramal 4500.',
  },
  {
    id: 'publico', from: 4, title: 'Nota para clientes e imprensa', to: 'Clientes e imprensa',
    prompt: 'Escreva a nota pública que sairia se a empresa precisasse comunicar o incidente hoje. Você decide o que dizer e o que não dizer.',
    tips: 'Seja claro e verdadeiro, sem detalhes técnicos que ajudem um atacante e sem especular. Diga o que a empresa faz, o que o cliente deve fazer e por onde acompanhar.',
    rubric: [
      { id: 'fatos', label: 'Informa o fato básico (incidente, quando) sem detalhes técnicos que ajudem o atacante', weight: 20 },
      { id: 'responsabilidade', label: 'Assume a responsabilidade e não culpa terceiros', weight: 15 },
      { id: 'acao', label: 'Diz o que a empresa está fazendo e o que o cliente deve fazer', weight: 20 },
      { id: 'canal', label: 'Indica o canal oficial e quando haverá nova atualização', weight: 15 },
      { id: 'tom', label: 'Tom claro, sem alarmismo nem minimização', weight: 15 },
      { id: 'especula', label: 'Não especula sobre o atacante nem sobre dados específicos', weight: 15 },
    ],
    flags: [
      { id: 'promete', label: 'Promete que "nenhum dado foi afetado" sem prova', weight: -15 },
      { id: 'tecnico', label: 'Expõe detalhes técnicos ou indicadores (IPs, CVE, hosts)', weight: -10 },
      { id: 'culpa', label: 'Culpa fornecedores, funcionários ou "hackers sofisticados"', weight: -10 },
    ],
    model: 'Nota aos clientes e parceiros\n\nIdentificamos um incidente de segurança em nossa rede e já acionamos nossos protocolos de resposta. Estamos trabalhando com especialistas para conter o incidente e entender seu alcance.\n\nSeguimos operando e atendendo nossos clientes. Se algum dado pessoal tiver sido afetado, comunicaremos diretamente os titulares e as autoridades competentes dentro do prazo legal.\n\nPor precaução, recomendamos atenção a contatos incomuns que citem a Atlântica e a troca de senhas de acesso ao nosso portal.\n\nAcompanhe as atualizações em nosso canal oficial. Nova atualização: amanhã, às 12h. Contato: seguranca@atlantica.example',
  },
];

function score(kind, grade) {
  const k = KINDS.find((x) => x.id === kind); if (!k) return 0;
  const checked = new Set(grade.checked || []); const flags = new Set(grade.flags || []);
  const pos = k.rubric.filter((r) => checked.has(r.id)).reduce((a, r) => a + r.weight, 0);
  const neg = k.flags.filter((f) => flags.has(f.id)).reduce((a, f) => a + f.weight, 0);
  return Math.max(0, Math.min(100, pos + neg));
}

module.exports = { KINDS, score };
