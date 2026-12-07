'use strict';
// Regenera as seções 9 em diante do documento da história completa (ondas, passagens, chamados, pessoas consultáveis).
// Uso: node tools/gen-historia.js
const fs = require('fs');
const path = require('path');
const { DAY_GUIDE } = require('../scenario/guide');
const { buildDocs } = require('../scenario');
const { PEOPLE, ENTRIES } = require('../scenario/npc');
const docs = buildDocs();
let o = '\n## 9. Duas publicações por dia (10:00 e 18:00)\n\nA onda 1 sai às 10:00 e a onda 2 às 18:00. Entre as duas, a equipe pode **pedir** evidências e consultar pessoas (seção 11), e você libera na hora.\n';
for (const g of DAY_GUIDE) {
  if (!g.waves.length) continue; o += `\n### Dia ${g.day} · ${g.date}\n`;
  for (const w of g.waves) { o += `\n**Onda ${w.n} · ${w.when}**: ${w.note}\n`; docs.filter((d) => d.day === g.day && !d.branch && !d.adminOnly && (d.wave || 1) === w.n).forEach((d) => { o += `- \`${d.id}\`: ${d.title}\n`; }); }
}
o += '\n## 10. Passagem de turno e chamados do negócio\n\nAs **passagens de turno** (modelo para a equipe copiar) chegam às 10:00 e resumem a noite anterior: itens abertos, fechados, janelas e pendências. Elas trazem o que o SOC viu, sem conclusões.\n\n';
docs.filter((d) => /-passagem$/.test(d.id)).forEach((d) => { o += `- \`${d.id}\`: ${d.title}\n`; });
o += '\nOs **chamados do negócio** criam o custo de conter (derrubar VPN, isolar estação, rotacionar credenciais):\n\n';
docs.filter((d) => /-chamado-/.test(d.id) && !d.branch).forEach((d) => { o += `- \`${d.id}\`: ${d.title}\n`; });
o += '\nConsequências liberadas pelas Ramificações quando a equipe toma a ação:\n\n- Encerrar todas as sessões VPN até o Dia 2 → `d3-br-chamado-vpn`\n- Isolar a estação de pivô até o Dia 3 → `d4-br-chamado-estacao`\n- Resetar a krbtgt até o Dia 3 → `d4-br-chamado-krbtgt`\n- Agir contra a pista falsa do CRM (wks-com-0066, tlemos ou 203.0.113.88) até o Dia 2 → `d3-br-chamado-comercial`\n';
o += '\n## 11. Quem a equipe pode consultar (respostas prontas)\n\nNa aba **Pedidos** o jogador escolhe com quem quer falar. O painel sugere a resposta e a evidência abaixo; você pode editar antes de enviar.\n';
for (const p of PEOPLE) { o += `\n### ${p.name}\n${p.role}. ${p.intro}\n\n`; ENTRIES.filter((e) => e.to === p.id).forEach((e) => { o += `- **${e.title}** (a partir do Dia ${e.day}): ${e.answer}${e.release ? ` *Libera: \`${e.release}\`.*` : ''}\n`; }); }
const f = path.join(__dirname, '..', 'scenario', 'docs', 'd5-historia-completa.md');
let s = fs.readFileSync(f, 'utf8'); const i = s.indexOf('\n## 9. Duas publicações'); if (i > 0) s = s.slice(0, i);
s = s.replace(/\n+$/, '\n') + o;
fs.writeFileSync(f, s);
fs.writeFileSync(path.join(__dirname, '..', 'HISTORIA-COMPLETA.md'), s.split('---\n').slice(2).join('---\n'));
console.log('ok');
