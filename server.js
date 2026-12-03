// VLESS over WebSocket 中转（Node 版，Render / HuggingFace / 任意容器平台通用）
// 作用：作为 Cloudflare Worker 之外的第二出口，绕过 "Worker 不能连接 CF 自身 IP 段" 的平台限制
// 兼容：与 split/cfproxy.js 的 VLESS 实现完全一致，本地只换 URL / UUID / token

'use strict';

const http = require('http');
const net = require('net');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = parseInt(process.env.PORT || '7860', 10);
const SECRET_PATH = process.env.SECRET_PATH || '/v2/sync/relayfallback';
const TOKEN = process.env.TOKEN || '4d89389852c924d2887eab7942887dce';
const UUID_HEX = (process.env.UUID_HEX || '46585250edab4f079e2a53da81dcbb60').toLowerCase();
const MAX_CONN = parseInt(process.env.MAX_CONN || '128', 10);

const DECOY = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Not Found</title><style>body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#fafafa;color:#333;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}main{text-align:center}h1{font-size:3rem;margin:0;color:#bbb}p{color:#888}</style></head><body><main><h1>404</h1><p>The requested URL was not found on this server.</p></main></body></html>`;

let active = 0;

function decoy(res) {
  res.writeHead(404, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'public, max-age=3600',
    'Content-Length': Buffer.byteLength(DECOY)
  });
  res.end(DECOY);
}

function parseVless(buf) {
  if (buf.length < 24) return null;
  let p = 0;
  if (buf[p++] !== 0) return null;                    // version
  const uuid = buf.subarray(p, p + 16).toString('hex');
  if (uuid !== UUID_HEX) return null;
  p += 16;
  const optLen = buf[p++];
  p += optLen;                                        // addons
  const cmd = buf[p++];
  if (cmd !== 1) return null;                         // 只处理 TCP
  const port = (buf[p++] << 8) | buf[p++];
  const atyp = buf[p++];
  let host = '';
  if (atyp === 1) {
    if (buf.length < p + 4) return null;
    host = [buf[p], buf[p + 1], buf[p + 2], buf[p + 3]].join('.');
    p += 4;
  } else if (atyp === 2 || atyp === 3) {
    // 注意：本项目的 cfproxy 用 3 表示域名（非标准 VLESS），2 为标准写法，两种都兼容
    const len = buf[p++];
    if (buf.length < p + len) return null;
    host = buf.subarray(p, p + len).toString('utf8');
    p += len;
  } else return null;
  if (!host || !port) return null;
  return { host, port, rest: buf.subarray(p) };
}

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

// /fetch 的小缓存：同一资源 5 分钟内不重复出境，既提速也降低被目标风控的概率
const CACHE_TTL = 5 * 60 * 1000;
const CACHE_MAX = 150;
const cache = new Map(); // url -> { status, type, buf, ts }

function cacheGet(url) {
  const hit = cache.get(url);
  if (!hit) return null;
  if (Date.now() - hit.ts > CACHE_TTL) { cache.delete(url); return null; }
  return hit;
}

function cacheSet(url, item) {
  if (item.buf.length > 3 * 1024 * 1024) return;
  cache.set(url, item);
  if (cache.size > CACHE_MAX) {
    const oldest = [...cache.entries()].sort((a, b) => a[1].ts - b[1].ts)[0];
    if (oldest) cache.delete(oldest[0]);
  }
}

const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch { return decoy(res); }

  // 只读抓取代理：用本机出口去取目标资源（图片 / 静态页），供浏览器改写后使用
  if (url.pathname === '/fetch' && url.searchParams.get('k') === TOKEN) {
    const target = url.searchParams.get('url');
    if (!target || !/^https?:\/\//i.test(target)) { res.writeHead(400); return res.end('bad url'); }

    const hit = cacheGet(target);
    if (hit) {
      res.writeHead(hit.status, {
        'content-type': hit.type,
        'cache-control': 'public, max-age=3600',
        'content-length': hit.buf.length,
        'x-cache': 'HIT'
      });
      return res.end(hit.buf);
    }

    try {
      const r = await fetch(target, {
        headers: {
          'user-agent': UA,
          'accept': req.headers['accept'] || 'image/avif,image/webp,image/*,*/*;q=0.8',
          'accept-language': 'en-US,en;q=0.9',
          'referer': 'https://x.com/'
        },
        redirect: 'follow'
      });
      const buf = Buffer.from(await r.arrayBuffer());
      const type = r.headers.get('content-type') || 'application/octet-stream';
      if (r.status === 200) cacheSet(target, { status: 200, type, buf, ts: Date.now() });
      res.writeHead(r.status, {
        'content-type': type,
        'cache-control': 'public, max-age=3600',
        'content-length': buf.length,
        'x-cache': 'MISS'
      });
      return res.end(buf);
    } catch (e) {
      res.writeHead(502, { 'content-type': 'text/plain' });
      return res.end('upstream error: ' + (e && e.message ? e.message : 'unknown'));
    }
  }

  // 非隧道路径一律返回同一份 404，外部看不出差异
  decoy(res);
});

const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false, maxPayload: 8 * 1024 * 1024 });

server.on('upgrade', (req, socket, head) => {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch { socket.destroy(); return; }
  if (url.pathname !== SECRET_PATH || url.searchParams.get('k') !== TOKEN || active >= MAX_CONN) {
    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

wss.on('connection', (ws) => {
  active++;
  let target = null;
  let opened = false;
  let closed = false;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    active--;
    try { if (target) target.destroy(); } catch { /* ignore */ }
    try { ws.close(); } catch { /* ignore */ }
  };

  ws.on('message', (data, isBinary) => {
    if (closed || !isBinary) return;
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);

    if (!opened) {
      const h = parseVless(buf);
      if (!h) { cleanup(); return; }
      target = net.connect({ host: h.host, port: h.port });
      target.setNoDelay(true);
      target.once('connect', () => {
        opened = true;
        try { ws.send(Buffer.from([0, 0])); } catch { cleanup(); return; }
        if (h.rest.length) target.write(h.rest);
      });
      target.on('data', (chunk) => {
        if (closed) return;
        try { ws.send(chunk); } catch { cleanup(); }
      });
      target.on('error', cleanup);
      target.on('close', cleanup);
      return;
    }
    if (target && !target.destroyed) target.write(buf);
  });

  ws.on('close', cleanup);
  ws.on('error', cleanup);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`relay listening on ${PORT} | path=${SECRET_PATH} | max=${MAX_CONN}`);
});
