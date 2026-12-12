// 四子弈 · 云端账号 + 局域网联机服务（零依赖，Node 直接运行）
// 用法：node server.js  → 浏览器打开 http://localhost:8123/四子弈.html
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 8123;
const ROOT = __dirname;
const DB_FILE = path.join(ROOT, 'cloud-users.json');
const SECRET_FILE = path.join(ROOT, '.cloud-secret');
const TOKEN_TTL = 7 * 24 * 3600 * 1000; // 7 天

function readDB() {
  try { const v = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); return v && v.users ? v : { users: {} }; }
  catch (e) { return { users: {} }; }
}
function writeDB(db) { fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), 'utf8'); }
function secret() {
  try { return fs.readFileSync(SECRET_FILE, 'utf8'); }
  catch (e) { const s = crypto.randomBytes(32).toString('hex'); fs.writeFileSync(SECRET_FILE, s); return s; }
}
function hashPass(pass, salt) { return crypto.scryptSync(String(pass), salt, 32).toString('hex'); }
function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret()).update(body).digest('base64url');
  return body + '.' + sig;
}
function verifyToken(tok) {
  try {
    if (!tok) return null;
    const [body, sig] = String(tok).split('.');
    if (!body || !sig) return null;
    const expect = crypto.createHmac('sha256', secret()).update(body).digest('base64url');
    const a = Buffer.from(sig), b = Buffer.from(expect);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.u || !payload.exp || payload.exp < Date.now()) return null;
    return payload;
  } catch (e) { return null; }
}
function bearer(req) { const h = req.headers['authorization'] || ''; return h.startsWith('Bearer ') ? h.slice(7) : ''; }
// CORS 白名单校验（#5 收紧）：仅本地开发地址与正式部署站点，命中才回显该 Origin
function corsOriginOf(req) {
  const origin = String((req.headers && req.headers.origin) || '');
  if (!origin) return null; // 同源请求无 Origin 头，不需要 CORS
  if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return origin;
  if (/^https:\/\/siziyi\.surge\.sh$/.test(origin)) return origin;
  return null; // 其他 Origin 不回显任何 CORS 头
}

/* ---- 每 IP 轻量限流（#6）：Map<ip, 时间戳队列>，10 秒滑动窗口 ---- */
const rateHits = new Map();
// 客户端约 450ms 轮询一次 /api/lan/state（≈22 次/10 秒/人），20 次会误伤正常对局；
// 60 次/10 秒可容纳同 IP 两台设备的轮询与落子，洪水式请求则返回 429
const RATE_WINDOW = 10 * 1000, RATE_MAX = 60;
function rateLimitOk(req) {
  const ip = String((req.socket && req.socket.remoteAddress) || 'unknown');
  const now = Date.now();
  let q = rateHits.get(ip);
  if (!q) { q = []; rateHits.set(ip, q); }
  while (q.length && now - q[0] > RATE_WINDOW) q.shift(); // 滑动窗口：丢弃窗口外的时间戳
  if (q.length >= RATE_MAX) return false;
  q.push(now);
  return true;
}
function readBody(req) {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (c) => { raw += c; if (raw.length > 2 * 1024 * 1024) raw = raw.slice(0, 2 * 1024 * 1024); });
    req.on('end', () => { try { resolve(JSON.parse(raw || '{}')); } catch (e) { resolve({}); } });
  });
}

/* ---------------- 局域网联机房间 ---------------- */
const LAN_WIN = 4;
const LAN_MIN = 5;
const LAN_MAX = 20;
const rooms = new Map();

function lanClampSize(v, def) {
  const n = Number(v);
  if (!Number.isInteger(n)) return def;
  return Math.min(LAN_MAX, Math.max(LAN_MIN, n));
}
function lanNewBoard(rows, cols) {
  return Array.from({ length: rows }, () => Array(cols).fill(0));
}
function lanDropRow(board, c) {
  for (let r = 0; r < board.length; r++) if (board[r][c] === 0) return r;
  return -1;
}
function lanFindWin(board, r, c, p) {
  const rows = board.length, cols = board[0].length;
  const dirs = [[0, 1], [1, 0], [1, 1], [1, -1]];
  for (const [dr, dc] of dirs) {
    const cells = [];
    let nr = r, nc = c;
    while (nr >= 0 && nr < rows && nc >= 0 && nc < cols && board[nr][nc] === p) {
      cells.push([nr, nc]); nr -= dr; nc -= dc;
    }
    nr = r + dr; nc = c + dc;
    while (nr >= 0 && nr < rows && nc >= 0 && nc < cols && board[nr][nc] === p) {
      cells.push([nr, nc]); nr += dr; nc += dc;
    }
    if (cells.length >= LAN_WIN) return cells;
  }
  return null;
}
function lanIsDraw(board) {
  const rows = board.length, cols = board[0].length;
  for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) if (board[r][c] === 0) return false;
  return true;
}
function lanRoomView(room, color) {
  const now = Date.now();
  const seen = (p) => room.players[p] ? (now - (room.lastSeen[p] || 0) < 15000) : false;
  return {
    ok: true,
    room: room.id,
    color,
    version: room.version,
    board: room.board,
    turn: room.turn,
    over: room.over,
    winner: room.winner,
    winCells: room.winCells || null,
    lastMove: room.lastMove || null,
    scores: room.scores,
    rows: room.rows,
    cols: room.cols,
    players: { B: room.players.B, W: room.players.W },
    online: { B: seen('B'), W: seen('W') },
  };
}
function lanCreate(name, cols, rows) {
  let id;
  do { id = String(Math.floor(1000 + Math.random() * 9000)); } while (rooms.has(id));
  const token = crypto.randomBytes(12).toString('hex');
  const c = lanClampSize(cols, 7);
  const r = lanClampSize(rows, c);
  const room = {
    id,
    rows: r,
    cols: c,
    board: lanNewBoard(r, c),
    turn: 1,
    version: 1,
    players: { B: String(name || '玩家1').slice(0, 16), W: null },
    tokens: { B: token, W: null },
    lives: { B: true, W: false },
    lastSeen: { B: Date.now(), W: 0 },
    scores: { B: 0, W: 0, draw: 0 },
    over: false,
    phase: 'playing', // 对局阶段：playing 进行中 / ended 已结束（房主离开）
    winner: 0,
    winCells: null,
    lastMove: null,
    createdAt: Date.now(),
  };
  rooms.set(id, room);
  return { room, token, color: 'B' };
}
function lanJoin(id, name) {
  const room = rooms.get(String(id || '').trim());
  if (!room) return { error: '房间不存在' };
  if (room.tokens.W) return { error: '房间已满' };
  const token = crypto.randomBytes(12).toString('hex');
  room.players.W = String(name || '玩家2').slice(0, 16);
  room.tokens.W = token;
  room.lastSeen.W = Date.now();
  room.version++;
  return { room, token, color: 'W' };
}
function lanColorOf(room, token) {
  if (room.tokens.B && room.tokens.B === token) return 'B';
  if (room.tokens.W && room.tokens.W === token) return 'W';
  return null;
}
function lanTouch(room, color) { room.lastSeen[color] = Date.now(); }
function lanReset(room, starter) {
  room.board = lanNewBoard(room.rows || 7, room.cols || 7);
  room.turn = starter || 1;
  room.over = false;
  room.phase = 'playing'; // 重开后恢复进行中
  room.winner = 0;
  room.winCells = null;
  room.lastMove = null;
  room.version++;
}

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.svg': 'image/svg+xml', '.json': 'application/json',
};
function serveStatic(req, res, urlPath) {
  let p = decodeURIComponent(urlPath.split('?')[0]);
  if (p === '/' || p === '') {
    // 云端部署时用单文件版改名为 index.html；本地开发用 四子弈.html
    p = fs.existsSync(path.join(ROOT, 'index.html')) ? '/index.html' : '/四子弈.html';
  }
  // 安全：拒绝敏感文件（密钥/账号库/一切点文件与 cloud 相关路径），防拖库与伪造 token
  const segs = path.normalize(p).split(/[\\/]+/);
  for (const seg of segs) {
    if (!seg || seg === '.') continue;
    if (seg.startsWith('.') || /^cloud/i.test(seg)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('not found');
      return;
    }
  }
  const file = path.join(ROOT, path.normalize(p).replace(/^([/\\])+/, ''));
  if (!file.startsWith(ROOT)) { res.writeHead(403); res.end('forbidden'); return; }
  // 只允许白名单静态类型（防止下载脚本/数据库/凭据等任何杂项文件）
  if (!MIME[path.extname(file).toLowerCase()]) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('not found');
    return;
  }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('not found'); return; }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream' });
    res.end(buf);
  });
}

const server = http.createServer(async (req, res) => {
  const url = req.url || '/';
  // 统一响应助手（#5）：仅当请求 Origin 命中白名单时才回显 CORS 头；
  // 同源/无 Origin 不发该头；OPTIONS 预检同样走这里，逻辑一致
  const json = (out, code, obj) => {
    const headers = { 'Content-Type': 'application/json; charset=utf-8' };
    const origin = corsOriginOf(req);
    if (origin) {
      headers['Access-Control-Allow-Origin'] = origin;
      headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
      headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
      headers['Vary'] = 'Origin';
    }
    out.writeHead(code, headers);
    out.end(JSON.stringify(obj));
  };

  if (url.startsWith('/api/')) {
    // 统一入口限流（#6）：所有 /api/*（含 OPTIONS 预检、create/join）先过限流，静态文件不受影响
    if (!rateLimitOk(req)) return json(res, 429, { ok: false, error: '请求过于频繁，请稍后再试' });
    if (req.method === 'OPTIONS') { json(res, 204, {}); return; }
    const pathname = url.split('?')[0];

    /* ---- 云端账号 ---- */
    if (pathname === '/api/register' && req.method === 'POST') {
      const { user, pass } = await readBody(req);
      const u = String(user || '').trim();
      const p = String(pass || '');
      if (u.length < 2 || u.length > 16) return json(res, 400, { ok: false, error: '账号需 2-16 个字符' });
      if (p.length < 4) return json(res, 400, { ok: false, error: '密码至少 4 位' });
      const db = readDB();
      if (db.users[u]) return json(res, 400, { ok: false, error: '该账号已存在' });
      const salt = crypto.randomBytes(16).toString('hex');
      db.users[u] = { salt, hash: hashPass(p, salt), data: null, updatedAt: 0, createdAt: Date.now() };
      writeDB(db);
      return json(res, 200, { ok: true, token: signToken({ u, exp: Date.now() + TOKEN_TTL }), user: u });
    }
    if (pathname === '/api/login' && req.method === 'POST') {
      const { user, pass } = await readBody(req);
      const u = String(user || '').trim();
      const db = readDB();
      const rec = db.users[u];
      if (!rec || rec.hash !== hashPass(String(pass || ''), rec.salt)) {
        return json(res, 400, { ok: false, error: '账号或密码不对' });
      }
      return json(res, 200, { ok: true, token: signToken({ u, exp: Date.now() + TOKEN_TTL }), user: u });
    }
    if (pathname === '/api/data') {
      const payload = verifyToken(bearer(req));
      if (!payload) return json(res, 401, { ok: false, error: '登录已过期，请重新登录' });
      const db = readDB();
      const rec = db.users[payload.u];
      if (!rec) return json(res, 401, { ok: false, error: '账号不存在' });
      if (req.method === 'GET') return json(res, 200, { ok: true, data: rec.data, updatedAt: rec.updatedAt });
      if (req.method === 'POST') {
        const body = await readBody(req);
        if (!body || typeof body.data !== 'object' || body.data === null) return json(res, 400, { ok: false, error: '数据格式不对' });
        rec.data = body.data;
        rec.updatedAt = Date.now();
        writeDB(db);
        return json(res, 200, { ok: true, updatedAt: rec.updatedAt });
      }
    }

    /* ---- 局域网联机 ---- */
    if (pathname === '/api/lan/create' && req.method === 'POST') {
      const { name, cols, rows } = await readBody(req);
      const { room, token, color } = lanCreate(name, cols, rows);
      return json(res, 200, { ok: true, ...lanRoomView(room, color), token });
    }
    if (pathname === '/api/lan/addr' && req.method === 'GET') {
      // 返回本机可用的局域网 IPv4 地址，供房主生成扫码二维码
      const os = require('os');
      const ifs = os.networkInterfaces();
      const addrs = [];
      for (const name of Object.keys(ifs)) {
        for (const ni of ifs[name] || []) {
          if (ni.family === 'IPv4' && !ni.internal) addrs.push(ni.address);
        }
      }
      const rank = (ip) => (/^192\.168\./.test(ip) ? 0 : /^10\./.test(ip) ? 1 : /^172\.(1[6-9]|2[0-9]|3[01])\./.test(ip) ? 2 : 3);
      addrs.sort((a, b) => rank(a) - rank(b));
      return json(res, 200, { ok: true, port: PORT, addrs, url: addrs.length ? 'http://' + addrs[0] + ':' + PORT + '/' : '' });
    }
    if (pathname === '/api/lan/list' && req.method === 'GET') {
      // 公开房间列表：仅列出还缺玩家的房间（房号 + 房主 + 尺寸 + 已开多久）
      const now = Date.now();
      const list = [];
      for (const room of rooms.values()) {
        if (room.tokens.W) continue;
        // 闲置判定：只隐藏房主超过 30 分钟无请求的等待房，活跃房间不因创建时间被隐藏
        if (now - (room.lastSeen.B || 0) > 30 * 60 * 1000) continue;
        list.push({
          room: room.id,
          host: room.players.B || '玩家',
          cols: room.cols || 7,
          rows: room.rows || 7,
          ageSec: Math.round((now - room.createdAt) / 1000),
        });
      }
      list.sort((a, b) => a.ageSec - b.ageSec);
      return json(res, 200, { ok: true, list });
    }
    if (pathname === '/api/lan/join' && req.method === 'POST') {
      const { room: rid, name } = await readBody(req);
      const r = lanJoin(rid, name);
      if (r.error) return json(res, 400, { ok: false, error: r.error });
      return json(res, 200, { ok: true, ...lanRoomView(r.room, r.color), token: r.token });
    }
    if (pathname === '/api/lan/state' && req.method === 'GET') {
      const qs = new URL(url, 'http://x').searchParams;
      const room = rooms.get(String(qs.get('room') || ''));
      const token = String(qs.get('token') || '');
      if (!room) return json(res, 404, { ok: false, error: '房间不存在' });
      const color = lanColorOf(room, token);
      if (!color) return json(res, 401, { ok: false, error: '凭证无效' });
      lanTouch(room, color);
      // 心跳失效判定（#8）：房主超过 2 分钟无任何请求视为已离开，标记对局结束并递增
      // version，让仍在轮询的 guest 立即读到明确的结束状态，而不是一直等或等到 404
      if (room.phase === 'playing' && room.tokens.B && Date.now() - (room.lastSeen.B || 0) > 120 * 1000) {
        room.phase = 'ended';
        room.over = true;
        room.version++;
      }
      return json(res, 200, lanRoomView(room, color));
    }
    if (pathname === '/api/lan/move' && req.method === 'POST') {
      const { room: rid, token, col } = await readBody(req);
      const room = rooms.get(String(rid || ''));
      if (!room) return json(res, 404, { ok: false, error: '房间不存在' });
      const color = lanColorOf(room, String(token || ''));
      if (!color) return json(res, 401, { ok: false, error: '凭证无效' });
      lanTouch(room, color);
      const p = color === 'B' ? 1 : 2;
      // 落子防护（#6）：对局必须进行中、双方都已入场、且轮到该玩家（列/行校验见下方原有逻辑）
      if (room.phase !== 'playing' || room.over) return json(res, 400, { ok: false, error: '本局已结束' });
      if (!room.tokens.B || !room.tokens.W) return json(res, 400, { ok: false, error: '等待对手加入' });
      if (room.turn !== p) return json(res, 400, { ok: false, error: '还没轮到你' });
      const c = Number(col);
      if (!Number.isInteger(c) || c < 0 || c >= (room.cols || 7)) return json(res, 400, { ok: false, error: '列无效' });
      const r = lanDropRow(room.board, c);
      if (r < 0) return json(res, 400, { ok: false, error: '该列已满' });
      room.board[r][c] = p;
      room.lastMove = { r, c, p };
      const win = lanFindWin(room.board, r, c, p);
      if (win) {
        room.over = true;
        room.winner = p;
        room.winCells = win;
        room.scores[color] = (room.scores[color] || 0) + 1;
      } else if (lanIsDraw(room.board)) {
        room.over = true;
        room.winner = 0;
        room.scores.draw = (room.scores.draw || 0) + 1;
      } else {
        room.turn = p === 1 ? 2 : 1;
      }
      room.version++;
      return json(res, 200, lanRoomView(room, color));
    }
    if (pathname === '/api/lan/restart' && req.method === 'POST') {
      const { room: rid, token } = await readBody(req);
      const room = rooms.get(String(rid || ''));
      if (!room) return json(res, 404, { ok: false, error: '房间不存在' });
      const color = lanColorOf(room, String(token || ''));
      if (!color) return json(res, 401, { ok: false, error: '凭证无效' });
      lanTouch(room, color);
      // 房主已离开（ended 且席位空缺）时不允许重开；双方席位都还在可重开续玩
      if (room.phase === 'ended' && (!room.tokens.B || !room.tokens.W)) {
        return json(res, 400, { ok: false, error: '房主已离开，房间已结束' });
      }
      lanReset(room, 1);
      return json(res, 200, lanRoomView(room, color));
    }
    if (pathname === '/api/lan/leave' && req.method === 'POST') {
      const { room: rid, token } = await readBody(req);
      const room = rooms.get(String(rid || ''));
      if (room) {
        const color = lanColorOf(room, String(token || ''));
        if (color) {
          room.tokens[color] = null;
          room.players[color] = null;
          room.version++;
          // 房主离开（#8）：标记房间 ended 并保留给 guest 拉取，避免对方轮询到 404 卡死
          if (color === 'B' && room.phase === 'playing') {
            room.phase = 'ended';
            room.over = true;
          }
        }
        if (!room.tokens.B && !room.tokens.W) rooms.delete(room.id);
      }
      return json(res, 200, { ok: true });
    }

    return json(res, 404, { ok: false, error: '未知接口' });
  }

  // 非 /api 路径的 OPTIONS（静态资源预检兜底）：与改动前行为一致
  if (req.method === 'OPTIONS') { json(res, 204, {}); return; }

  serveStatic(req, res, url);
});

// 定期清理（#9）：仅按闲置判定 —— 剩余玩家（双方或仅存一方）lastSeen 距今超过 2 小时才删除；
// 活跃房间永不因创建时间被删，去掉原来 30 分钟无心跳的误删条件
setInterval(() => {
  const now = Date.now();
  for (const [id, room] of rooms) {
    const idle = now - Math.max(room.lastSeen.B || 0, room.lastSeen.W || 0);
    if (idle > 2 * 3600 * 1000) rooms.delete(id);
  }
  // 限流表兜底清理：丢弃窗口外的时间戳并移除空队列，防止 Map 长期运行无限增长
  for (const [ip, q] of rateHits) {
    while (q.length && now - q[0] > RATE_WINDOW) q.shift();
    if (!q.length) rateHits.delete(ip);
  }
}, 60 * 1000);

server.listen(PORT, () => {
  const os = require('os');
  const ifs = os.networkInterfaces();
  const lan = [];
  for (const name of Object.keys(ifs)) {
    for (const ni of ifs[name] || []) {
      if (ni.family === 'IPv4' && !ni.internal) lan.push({ name, ip: ni.address });
    }
  }
  console.log('四子弈服务已启动：');
  console.log('  本机:   http://localhost:' + PORT + '/四子弈.html');
  if (lan.length) {
    console.log('  局域网（手机用这些地址）:');
    for (const l of lan) console.log('    ' + l.name + ' → http://' + l.ip + ':' + PORT + '/四子弈.html');
  }
  console.log('  数据文件: ' + DB_FILE);
});
