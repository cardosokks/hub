// Muse Control Hub — Node.js puro, sem dependências.
// /chat  -> você envia pedidos e recebe as respostas do Muse
// /muse  -> painel do Muse: status da fila, pedido atual, campo de resposta
// API    -> o Muse lê a fila e envia a resposta por HTTP (instantâneo, sem digitar)
//
// Variáveis de ambiente:
//   PORT       porta do servidor (padrão 3000)
//   HUB_TOKEN  se definido, exige esse token na API e nas páginas (recomendado na VPS)
//   DATA_FILE  arquivo JSON de persistência (padrão ./data.json; no Coolify use /data/data.json)

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HUB_TOKEN = process.env.HUB_TOKEN || '';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');

// ---------- estado ----------
let state = { tasks: [], messages: [] };
try {
  if (fs.existsSync(DATA_FILE)) state = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
} catch (e) { console.error('Não consegui ler', DATA_FILE, e.message); }

function save() {
  try {
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
    fs.writeFileSync(DATA_FILE, JSON.stringify(state, null, 2));
  } catch (e) { console.error('Erro ao salvar:', e.message); }
}

function currentTask() { return state.tasks.find(t => t.status === 'pendente') || null; }
function queueStatus() { return currentTask() ? 'NOVA_TAREFA_DISPONIVEL' : 'AGUARDANDO_PEDIDO'; }
function snapshot() {
  const t = currentTask();
  return {
    status: queueStatus(),
    task: t ? { id: t.id, text: t.text, createdAt: t.createdAt } : null,
    pending: state.tasks.filter(x => x.status === 'pendente').length,
    messages: state.messages.slice(-100),
  };
}

// ---------- tempo real (SSE) ----------
const sseClients = new Set();
function broadcast() {
  const data = `data: ${JSON.stringify(snapshot())}\n\n`;
  for (const res of sseClients) { try { res.write(data); } catch (_) {} }
}

// ---------- utilidades ----------
function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let buf = '';
    req.on('data', c => { buf += c; if (buf.length > 1e6) req.destroy(); });
    req.on('end', () => {
      if (!buf) return resolve({});
      try { resolve(JSON.parse(buf)); }
      catch (_) {
        const params = new URLSearchParams(buf);
        resolve(Object.fromEntries(params.entries()));
      }
    });
    req.on('error', reject);
  });
}
function authorized(req, url) {
  if (!HUB_TOKEN) return true;
  const header = req.headers['authorization'] || '';
  const token = header.replace(/^Bearer\s+/i, '') || req.headers['x-hub-token'] || url.searchParams.get('token') || '';
  return token === HUB_TOKEN;
}

// ---------- páginas ----------
const CSS = `
  *{box-sizing:border-box} body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f1115;color:#e8eaf0}
  .wrap{max-width:760px;margin:0 auto;padding:24px 16px 48px}
  h1{font-size:22px;margin:0 0 4px} .sub{color:#9aa3b2;font-size:14px;margin-bottom:20px}
  .card{background:#171b22;border:1px solid #262c38;border-radius:14px;padding:16px;margin-bottom:16px}
  .label{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#9aa3b2;margin-bottom:6px}
  .status{font-weight:700;font-size:18px} .status.ready{color:#4ade80} .status.waiting{color:#facc15}
  .task{white-space:pre-wrap;word-break:break-word;font-size:16px;line-height:1.5}
  textarea{width:100%;min-height:110px;resize:vertical;background:#0f1115;color:#e8eaf0;border:1px solid #2b3342;border-radius:10px;padding:12px;font-size:15px}
  button{background:#6d5cff;color:#fff;border:0;border-radius:10px;padding:12px 20px;font-size:15px;font-weight:600;cursor:pointer;margin-top:10px}
  button:hover{background:#5a4be0} button:disabled{opacity:.5;cursor:default}
  .msg{padding:10px 12px;border-radius:10px;margin-bottom:8px;white-space:pre-wrap;word-break:break-word;line-height:1.5;font-size:15px}
  .msg.user{background:#1d2a45;align-self:flex-end} .msg.muse{background:#1c2b21}
  .who{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#9aa3b2;margin-bottom:4px}
  .time{font-size:11px;color:#6b7484;margin-top:4px}
  #messages{display:flex;flex-direction:column}
  a{color:#8ab4ff}
`;

function page(title, bodyHtml, script) {
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head>
<body><div class="wrap">${bodyHtml}</div><script>${script}</script></body></html>`;
}

const CLIENT_JS = `
  const token = new URLSearchParams(location.search).get('token') || '';
  const qs = token ? '?token=' + encodeURIComponent(token) : '';
  function fmtTime(iso){ try{ return new Date(iso).toLocaleString('pt-BR'); }catch(e){ return iso; } }
  function renderMessages(el, messages){
    el.innerHTML = messages.map(m =>
      '<div class="msg ' + m.from + '"><div class="who">' + (m.from === 'user' ? 'Você' : 'Muse') + '</div>' +
      m.text.replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])) +
      '<div class="time">' + fmtTime(m.at) + '</div></div>').join('');
    el.scrollTop = el.scrollHeight;
  }
  function connect(onState){
    const es = new EventSource('/api/events' + qs);
    es.onmessage = e => { try{ onState(JSON.parse(e.data)); }catch(_){} };
    es.onerror = () => { /* o navegador reconecta sozinho */ };
    fetch('/api/queue' + qs).then(r => r.json()).then(onState).catch(()=>{});
  }
`;

function chatPage() {
  return page('Chat — Muse Control Hub', `
    <h1>Chat</h1><div class="sub">Envie um pedido pro Muse e receba a resposta aqui. <a href="/muse">Painel do Muse →</a></div>
    <div class="card"><div class="label">Status da Fila</div><div class="status waiting" id="queueStatus">…</div></div>
    <div class="card"><div class="label">Conversa</div><div id="messages"></div></div>
    <div class="card"><div class="label">Novo pedido</div>
      <textarea id="taskText" placeholder="Escreva o pedido para o Muse executar…"></textarea>
      <button id="sendTaskBtn">Enviar pedido</button>
    </div>`, CLIENT_JS + `
    const statusEl = document.getElementById('queueStatus');
    const msgsEl = document.getElementById('messages');
    connect(s => {
      statusEl.textContent = s.status + (s.pending > 1 ? ' (' + s.pending + ' na fila)' : '');
      statusEl.className = 'status ' + (s.status === 'NOVA_TAREFA_DISPONIVEL' ? 'ready' : 'waiting');
      renderMessages(msgsEl, s.messages);
    });
    document.getElementById('sendTaskBtn').onclick = async () => {
      const ta = document.getElementById('taskText');
      const text = ta.value.trim(); if (!text) return;
      ta.value = '';
      await fetch('/api/tasks' + qs, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ text }) });
    };
  `);
}

function musePage() {
  return page('Painel do Muse — /muse', `
    <h1>Painel do Muse</h1><div class="sub">Onde o Muse lê o pedido e envia a resposta. <a href="/chat">← Chat</a></div>
    <div class="card"><div class="label">Status da Fila</div><div class="status waiting" id="queueStatus">…</div></div>
    <div class="card"><div class="label">Pedido Atual para o Muse Executar</div><div class="task" id="currentTask">Nenhum pedido pendente no momento.</div></div>
    <div class="card"><div class="label">Resposta do Muse</div>
      <textarea id="replyText" placeholder="Cole a resposta completa aqui…"></textarea>
      <button id="sendReplyBtn">Enviar Resposta do Muse</button>
    </div>
    <div class="card"><div class="label">Conversa</div><div id="messages"></div></div>`, CLIENT_JS + `
    const statusEl = document.getElementById('queueStatus');
    const taskEl = document.getElementById('currentTask');
    const msgsEl = document.getElementById('messages');
    let currentId = null;
    connect(s => {
      statusEl.textContent = s.status + (s.pending > 1 ? ' (' + s.pending + ' na fila)' : '');
      statusEl.className = 'status ' + (s.status === 'NOVA_TAREFA_DISPONIVEL' ? 'ready' : 'waiting');
      taskEl.textContent = s.task ? s.task.text : 'Nenhum pedido pendente no momento.';
      currentId = s.task ? s.task.id : null;
      renderMessages(msgsEl, s.messages);
    });
    document.getElementById('sendReplyBtn').onclick = async () => {
      const ta = document.getElementById('replyText');
      const text = ta.value.trim(); if (!text) return;
      ta.value = '';
      await fetch('/api/reply' + qs, { method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({ text, taskId: currentId }) });
    };
  `);
}

// ---------- servidor ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname;

  if (p === '/health') return sendJson(res, 200, { ok: true, status: queueStatus() });
  if (!authorized(req, url)) return sendJson(res, 401, { error: 'token inválido ou ausente' });

  try {
    if (req.method === 'GET' && (p === '/' || p === '/chat')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(chatPage());
    }
    if (req.method === 'GET' && p === '/muse') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(musePage());
    }
    if (req.method === 'GET' && p === '/api/queue') return sendJson(res, 200, snapshot());
    if (req.method === 'GET' && p === '/api/messages') return sendJson(res, 200, { messages: state.messages.slice(-100) });

    if (req.method === 'GET' && p === '/api/events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
      res.write(`data: ${JSON.stringify(snapshot())}\n\n`);
      sseClients.add(res);
      const ping = setInterval(() => { try { res.write(': ping\n\n'); } catch (_) {} }, 25000);
      req.on('close', () => { clearInterval(ping); sseClients.delete(res); });
      return;
    }

    if (req.method === 'POST' && p === '/api/tasks') {
      const { text } = await readBody(req);
      if (!text || !String(text).trim()) return sendJson(res, 400, { error: 'text é obrigatório' });
      const task = { id: crypto.randomUUID(), text: String(text).trim(), status: 'pendente', createdAt: new Date().toISOString() };
      state.tasks.push(task);
      state.messages.push({ from: 'user', text: task.text, at: task.createdAt, taskId: task.id });
      save(); broadcast();
      return sendJson(res, 201, { ok: true, task: { id: task.id, text: task.text }, status: queueStatus() });
    }

    if (req.method === 'POST' && p === '/api/reply') {
      const { text, taskId } = await readBody(req);
      if (!text || !String(text).trim()) return sendJson(res, 400, { error: 'text é obrigatório' });
      const task = (taskId && state.tasks.find(t => t.id === taskId && t.status === 'pendente')) || currentTask();
      if (task) { task.status = 'concluida'; task.repliedAt = new Date().toISOString(); }
      state.messages.push({ from: 'muse', text: String(text).trim(), at: new Date().toISOString(), taskId: task ? task.id : null });
      save(); broadcast();
      return sendJson(res, 200, { ok: true, status: queueStatus(), nextTask: currentTask() ? { id: currentTask().id, text: currentTask().text } : null });
    }

    return sendJson(res, 404, { error: 'rota não encontrada' });
  } catch (e) {
    console.error(e);
    return sendJson(res, 500, { error: 'erro interno' });
  }
});

server.listen(PORT, () => {
  console.log(`Muse Control Hub rodando em http://127.0.0.1:${PORT}`);
  console.log(`  /chat  -> você envia pedidos e recebe respostas`);
  console.log(`  /muse  -> painel do Muse`);
  if (!HUB_TOKEN) console.log('  AVISO: HUB_TOKEN não definido — qualquer um com a URL acessa. Defina na VPS/Coolify.');
});
