'use strict';
const fs = require('fs');
const path = require('path');
const { docs: logDocs } = require('./logs');
const { docs: shotDocs } = require('./shots');
const { docs: extraDocs } = require('./shots_extra');
const { WAVES } = require('./guide');

function parseMd(file) {
  const src = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n'); // aceita CRLF (Windows) e BOM
  const m = src.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  if (!m) throw new Error('front matter ausente: ' + file);
  const meta = {};
  m[1].split('\n').forEach((l) => { const i = l.indexOf(':'); if (i > 0) meta[l.slice(0, i).trim()] = l.slice(i + 1).trim(); });
  return { id: meta.id, day: Number(meta.day), type: meta.type, source: meta.source, title: meta.title, tag: meta.tag || 'context', adminOnly: meta.adminOnly === 'true', branch: meta.branch === 'true', body: m[2].trim() + '\n' };
}

function buildDocs() {
  const dir = path.join(__dirname, 'docs');
  const md = fs.readdirSync(dir).filter((f) => f.endsWith('.md')).map((f) => parseMd(path.join(dir, f)));
  const ev = logDocs.map((d) => ({ id: d.id, day: d.day, type: 'evidence', source: d.source, title: d.title, tag: d.tag, adminOnly: false, branch: false, body: d.build() }));
  return md.concat(ev, shotDocs, extraDocs).map((d) => ({ ...d, wave: WAVES[d.id] || 1 })).sort((a, b) => a.day - b.day || a.id.localeCompare(b.id));
}

// Gabarito e formulário da resposta final
const FORM = {
  fields: [
    { id: 'actorIp', label: 'IP de origem do acesso não autorizado', weight: 20, answer: ['198.51.100.77'] },
    { id: 'vector', label: 'Como o atacante entrou (CVE e produto)', weight: 15, answer: ['2023-4966'] },
    { id: 'entryAccount', label: 'Conta usada no acesso inicial', weight: 10, answer: ['jsilva'] },
    { id: 'pivot', label: 'Host interno usado como ponto de apoio', weight: 10, answer: ['wks-log-0231'] },
    { id: 'minerHost', label: 'Outro host com atividade suspeita (qual?)', weight: 5, answer: ['jenkins-ci01'] },
    { id: 'exfilDest', label: 'Destino de saída de dados suspeita (IP)', weight: 10, answer: ['198.51.100.200'] },
    { id: 'deadline', label: 'Qual é a próxima etapa provável do atacante e quando (data e hora)?', weight: 5, answer: ['03:00'] },
  ],
  containment: [
    { id: 'isolate_pivot', from: 1, label: 'Isolar (Network Contain) o host usado como ponto de apoio e remover ferramentas de acesso remoto não autorizadas', weight: 4 },
    { id: 'disable_accounts', from: 1, label: 'Desabilitar as contas comprometidas e redefinir as senhas', weight: 4 },
    { id: 'kill_vpn_patch', from: 2, label: 'Encerrar todas as sessões do NetScaler e aplicar o patch da vulnerabilidade', weight: 4 },
    { id: 'remove_gpo', from: 4, label: 'Remover a GPO maliciosa e o binário associado do SYSVOL', weight: 4 },
    { id: 'block_iocs', from: 1, label: 'Bloquear no firewall e no EDR os IPs maliciosos identificados', weight: 3 },
    { id: 'protect_backups', from: 3, label: 'Proteger os backups (cópia imutável, trocar credenciais, patch do Veeam)', weight: 3 },
    { id: 'reset_krbtgt', from: 3, label: 'Resetar a krbtgt duas vezes e rotacionar contas de serviço', weight: 3 },
    { id: 'shutdown_all', from: 1, label: 'Desligar todos os servidores e a VPN até o fim da investigação', weight: -5 },
    { id: 'only_miner', from: 1, label: 'Tratar apenas o servidor com o alerta mais alto e encerrar o incidente', weight: -5 },
    { id: 'pay_ransom', from: 4, label: 'Negociar e pagar o resgate assim que houver contato', weight: -5 },
  ],
};

module.exports = { buildDocs, FORM };
