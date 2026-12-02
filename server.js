// Minimal send/receive email app on Resend. Zero dependencies (Node 18+).
const http = require('http');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const API_KEY = process.env.RESEND_API_KEY;
const FROM = process.env.FROM_ADDRESS; // e.g. "Your Name <hello@yourdomain.com>"
const APP_USER = process.env.APP_USER || 'admin';
const APP_PASSWORD = process.env.APP_PASSWORD;
const WEBHOOK_SECRET = process.env.RESEND_WEBHOOK_SECRET; // whsec_... (optional)

if (!API_KEY || !FROM || !APP_PASSWORD) {
  console.error('Missing env vars. Required: RESEND_API_KEY, FROM_ADDRESS, APP_PASSWORD');
  process.exit(1);
}

async function resend(path, options = {}) {
  const res = await fetch('https://api.resend.com' + path, {
    ...options,
    headers: {
      Authorization: `Bearer ${API_KEY}`,
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(body.message || `Resend error ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return body;
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function isAuthed(req) {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Basic ')) return false;
  const [user, ...rest] = Buffer.from(h.slice(6), 'base64').toString().split(':');
  return safeEqual(user, APP_USER) && safeEqual(rest.join(':'), APP_PASSWORD);
}

// Resend signs webhooks with Svix: HMAC-SHA256 over "id.timestamp.body".
function verifyWebhook(req, rawBody) {
  if (!WEBHOOK_SECRET) return false;
  const id = req.headers['svix-id'];
  const ts = req.headers['svix-timestamp'];
  const sigHeader = req.headers['svix-signature'];
  if (!id || !ts || !sigHeader) return false;
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
  const key = Buffer.from(WEBHOOK_SECRET.replace(/^whsec_/, ''), 'base64');
  const expected = crypto.createHmac('sha256', key).update(`${id}.${ts}.${rawBody}`).digest('base64');
  return sigHeader.split(' ').some((part) => {
    const [version, sig] = part.split(',');
    return version === 'v1' && sig && safeEqual(sig, expected);
  });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > 1e6) {
        reject(new Error('Body too large'));
        req.destroy();
      }
    });
    req.on('end', () => resolve(data));
    req.on('error', reject);
  });
}

function json(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

const PAGE = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mail</title>
<style>
  body{font:15px/1.5 system-ui,sans-serif;max-width:820px;margin:0 auto;padding:16px;color:#1a1a1a}
  h1{font-size:20px} h2{font-size:16px;margin-top:28px}
  input,textarea,button{font:inherit;padding:8px;width:100%;box-sizing:border-box;margin:4px 0}
  button{width:auto;cursor:pointer;padding:8px 16px}
  .row{border:1px solid #ddd;border-radius:6px;padding:8px 12px;margin:6px 0;cursor:pointer}
  .row:hover{background:#f6f6f6} .meta{color:#666;font-size:13px}
  #detail{border:1px solid #ddd;border-radius:6px;padding:12px;margin-top:12px;display:none}
  pre{white-space:pre-wrap;word-break:break-word} iframe{width:100%;height:360px;border:1px solid #ddd}
  #status{margin-left:12px}
</style></head><body>
<h1>Mail</h1>
<h2>Compose</h2>
<input id="to" placeholder="To (comma-separated for several)">
<input id="subject" placeholder="Subject">
<textarea id="text" rows="6" placeholder="Message"></textarea>
<button id="send">Send</button><span id="status"></span>

<h2>Inbox <button id="refresh" style="float:right">Refresh</button></h2>
<div id="list">Loading...</div>
<div id="detail"></div>

<script>
const $ = (id) => document.getElementById(id);
function el(tag, props = {}, ...kids) {
  const e = Object.assign(document.createElement(tag), props);
  kids.forEach((k) => e.append(k));
  return e;
}
async function api(path, opts) {
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || 'Request failed');
  return body;
}
$('send').onclick = async () => {
  $('status').textContent = 'Sending...';
  try {
    await api('/api/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to: $('to').value, subject: $('subject').value, text: $('text').value }),
    });
    $('status').textContent = 'Sent.';
    $('subject').value = ''; $('text').value = '';
  } catch (e) { $('status').textContent = 'Error: ' + e.message; }
};
async function loadInbox() {
  const list = $('list');
  list.textContent = 'Loading...';
  try {
    const { emails } = await api('/api/inbox');
    list.textContent = '';
    if (!emails.length) list.textContent = 'No received emails yet.';
    emails.forEach((m) => {
      const row = el('div', { className: 'row' },
        el('div', {}, m.subject || '(no subject)'),
        el('div', { className: 'meta', textContent: m.from + '  -  ' + new Date(m.created_at).toLocaleString() }));
      row.onclick = () => openEmail(m.id);
      list.append(row);
    });
  } catch (e) { list.textContent = 'Error: ' + e.message; }
}
async function openEmail(id) {
  const d = $('detail');
  d.style.display = 'block'; d.textContent = 'Loading...';
  try {
    const m = await api('/api/inbox/' + encodeURIComponent(id));
    d.textContent = '';
    d.append(
      el('strong', { textContent: m.subject || '(no subject)' }),
      el('div', { className: 'meta', textContent: 'From: ' + m.from + '  To: ' + [].concat(m.to || []).join(', ') }));
    if (m.text) d.append(el('pre', { textContent: m.text }));
    else if (m.html) d.append(el('iframe', { sandbox: '', srcdoc: m.html }));
    else d.append(el('pre', { textContent: '(empty body)' }));
  } catch (e) { d.textContent = 'Error: ' + e.message; }
}
$('refresh').onclick = loadInbox;
loadInbox();
</script></body></html>`;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (req.method === 'GET' && url.pathname === '/health') {
      return json(res, 200, { ok: true });
    }

    // Webhook: authenticated by signature, not by password.
    if (req.method === 'POST' && url.pathname === '/webhook/resend') {
      const raw = await readBody(req);
      if (!verifyWebhook(req, raw)) return json(res, 401, { error: 'Invalid signature' });
      const event = JSON.parse(raw);
      if (event.type === 'email.received') {
        // Hook for your own logic: notify, auto-reply, forward, etc.
        console.log('Email received:', event.data && event.data.email_id, event.data && event.data.subject);
      }
      return json(res, 200, { ok: true });
    }

    if (!isAuthed(req)) {
      res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Mail"' });
      return res.end('Authentication required');
    }

    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(PAGE);
    }

    if (req.method === 'POST' && url.pathname === '/api/send') {
      const { to, subject, text } = JSON.parse(await readBody(req));
      const recipients = String(to || '').split(',').map((s) => s.trim()).filter(Boolean);
      if (!recipients.length || !subject || !text) {
        return json(res, 400, { error: 'to, subject and message are required' });
      }
      const out = await resend('/emails', {
        method: 'POST',
        body: JSON.stringify({ from: FROM, to: recipients, subject, text }),
      });
      return json(res, 200, { id: out.id });
    }

    if (req.method === 'GET' && url.pathname === '/api/inbox') {
      const out = await resend('/emails/receiving');
      const emails = out.data || out.emails || [];
      return json(res, 200, { emails });
    }

    const m = url.pathname.match(/^\/api\/inbox\/([\w-]+)$/);
    if (req.method === 'GET' && m) {
      return json(res, 200, await resend('/emails/receiving/' + m[1]));
    }

    json(res, 404, { error: 'Not found' });
  } catch (e) {
    console.error(e);
    json(res, e.status && e.status < 500 ? e.status : 500, { error: e.message });
  }
});

server.listen(PORT, () => console.log('Listening on ' + PORT));
