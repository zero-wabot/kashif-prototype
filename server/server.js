// Kashif — zero-dependency HTTP service.
//   GET  /healthz              liveness
//   POST /api/analyze          { text } -> full verdict JSON
//   POST /webhook/whatsapp     { from, text } -> { reply } WhatsApp-shaped answer (Baileys bridge)
//   GET  /*                    the static demo in the repo root
// Run: node server/server.js   (PORT env, default 8080)
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { analyze } from '../core/engine.mjs';

const root = path.resolve(import.meta.dirname, '..');
const model = JSON.parse(fs.readFileSync(path.join(root, 'model/model.json'), 'utf8'));
const PORT = process.env.PORT || 8080;

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.md': 'text/markdown; charset=utf-8' };

function json(res, code, body) {
  const s = JSON.stringify(body);
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': '*' });
  res.end(s);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

// The message a user sees back on WhatsApp. Short, Egyptian Arabic, action first.
function whatsappReply(r) {
  if (r.label === 'safe') return 'الرسالة دي غالبًا عادية، مفيش فيها علامات نصب واضحة.\nلو فيها لينك غريب برضه متدخلش بياناتك.';
  const head = r.label === 'scam' ? '⚠️ دي رسالة نصب' : '⚠️ الرسالة دي مشبوهة';
  const why = r.reasons.slice(0, 3).map((x) => '• ' + x.label).join('\n');
  return `${head} (${r.familyAr})\n${why ? '\nليه:\n' + why + '\n' : ''}\n${r.advice}`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname === '/healthz') return json(res, 200, { ok: true, model: model.version });
    if (url.pathname === '/api/analyze' && req.method === 'POST') {
      const body = await readBody(req);
      if (!body.text) return json(res, 400, { error: 'text is required' });
      return json(res, 200, analyze(model, body.text));
    }
    if (url.pathname === '/webhook/whatsapp' && req.method === 'POST') {
      const body = await readBody(req);
      if (!body.text) return json(res, 400, { error: 'text is required' });
      const r = analyze(model, body.text);
      return json(res, 200, { to: body.from || null, reply: whatsappReply(r), verdict: r.label, score: +r.score.toFixed(3), family: r.family });
    }
    // static
    let p = decodeURIComponent(url.pathname);
    if (p === '/') p = '/index.html';
    const file = path.join(root, path.normalize(p).replace(/^([.][.][/\\])+/, ''));
    if (!file.startsWith(root) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }); return res.end('not found');
    }
    res.writeHead(200, { 'content-type': MIME[path.extname(file)] || 'application/octet-stream' });
    fs.createReadStream(file).pipe(res);
  } catch (err) {
    json(res, 500, { error: String(err && err.message || err) });
  }
});

server.listen(PORT, () => console.log('kashif listening on http://localhost:' + PORT));
