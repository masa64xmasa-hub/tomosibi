const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const CODE = process.env.INVITE_CODE;
const DB_URL = process.env.DATABASE_URL;
const MAX_MEMBERS = +process.env.MAX_MEMBERS || (CODE ? 20 : 500);
const TZ = process.env.TZ_NAME || 'Asia/Tokyo';
if (!DB_URL) { console.error('DATABASE_URL is required'); process.exit(1); }

const H = 3600000, BASE = 48 * H, EXT = 24 * H, KEEP = 3;
const ICONS = ['tulip', 'cup', 'phones', 'leaf', 'moon', 'star'];

const pool = new Pool({ connectionString: DB_URL, ssl: /localhost|127\.0\.0\.1/.test(DB_URL) ? false : { rejectUnauthorized: false } });

async function init() {
  await pool.query(`
    create table if not exists members(
      id text primary key, n text unique not null, e text not null, token text unique not null);
    create table if not exists posts(
      id text primary key, u text not null references members(id), t text not null, at bigint not null);
    create table if not exists lights(
      post_id text references posts(id) on delete cascade,
      member_id text references members(id),
      primary key(post_id, member_id));`);
}

const life = p => p.at + BASE + p.l.length * EXT;
const kept = p => p.l.length >= KEEP;
const dayKey = ts => new Date(ts).toLocaleDateString('en-CA', { timeZone: TZ });
const pub = m => ({ id: m.id, n: m.n, e: m.e });

async function loadPosts() {
  const { rows } = await pool.query(`
    select p.id, p.u, p.t, p.at::float8 as at,
      coalesce(array_agg(l.member_id) filter (where l.member_id is not null), '{}') as l
    from posts p left join lights l on l.post_id = p.id group by p.id`);
  return rows;
}

async function prune() {
  const now = Date.now();
  const rows = await loadPosts();
  const dead = rows.filter(p => !kept(p) && life(p) <= now).map(p => p.id);
  if (dead.length) await pool.query('delete from posts where id = any($1)', [dead]);
  return rows.filter(p => !dead.includes(p.id));
}
setInterval(() => prune().catch(console.error), 10 * 60 * 1000);

function same(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

const tries = new Map();
function limited(ip) {
  const now = Date.now();
  const list = (tries.get(ip) || []).filter(t => now - t < 10 * 60 * 1000);
  list.push(now);
  tries.set(ip, list);
  return list.length > 10;
}

const wrap = fn => (req, res, next) => fn(req, res, next).catch(e => {
  console.error(e);
  res.status(500).json({ error: 'サーバーエラーです' });
});

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.get('/healthz', (req, res) => res.send('ok'));
app.get('/api/config', (req, res) => res.json({ open: !CODE }));

const auth = wrap(async (req, res, next) => {
  const token = (req.headers.authorization || '').replace(/^Bearer /, '');
  const { rows } = token ? await pool.query('select * from members where token = $1', [token]) : { rows: [] };
  if (!rows[0]) return res.status(401).json({ error: '認証が必要です' });
  req.me = rows[0];
  next();
});

app.post('/api/join', wrap(async (req, res) => {
  if (limited(req.ip)) return res.status(429).json({ error: '時間をおいて試してください' });
  const { code, name, icon } = req.body || {};
  if (CODE && !same(code || '', CODE)) return res.status(403).json({ error: '合言葉が違います' });
  const n = String(name || '').trim().slice(0, 12);
  if (!n) return res.status(400).json({ error: '名前を入力してください' });
  if (!ICONS.includes(icon)) return res.status(400).json({ error: 'アイコンを選んでください' });
  const cnt = await pool.query('select count(*)::int as c from members');
  if (cnt.rows[0].c >= MAX_MEMBERS) return res.status(403).json({ error: '定員に達しています' });
  const id = crypto.randomBytes(6).toString('hex'), token = crypto.randomBytes(24).toString('hex');
  try {
    await pool.query('insert into members(id,n,e,token) values($1,$2,$3,$4)', [id, n, icon, token]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'その名前は使われています' });
    throw e;
  }
  res.json({ token });
}));

app.get('/api/state', auth, wrap(async (req, res) => {
  const now = Date.now(), me = req.me;
  const rows = await prune();
  const members = (await pool.query('select id,n,e from members order by n')).rows;
  const icon = Object.fromEntries(members.map(m => [m.id, m.e]));
  const posts = rows.map(p => ({
    id: p.id, u: p.u, t: p.t, age: now - p.at,
    k: kept(p),
    ratio: kept(p) ? 1 : Math.min(1, Math.max(0, (life(p) - now) / (BASE + EXT * 2))),
    mine: p.l.includes(me.id),
    by: p.u === me.id ? p.l.map(id => icon[id]).filter(Boolean) : undefined
  })).sort((a, b) => a.age - b.age);
  res.json({
    me: pub(me), members, posts,
    posted: rows.some(p => p.u === me.id && dayKey(p.at) === dayKey(now))
  });
}));

app.post('/api/posts', auth, wrap(async (req, res) => {
  const t = String((req.body || {}).t || '').trim();
  if (!t || t.length > 140) return res.status(400).json({ error: '1〜140文字で入力してください' });
  const now = Date.now();
  const last = await pool.query('select at::float8 as at from posts where u = $1 order by at desc limit 1', [req.me.id]);
  if (last.rows[0] && dayKey(last.rows[0].at) === dayKey(now))
    return res.status(409).json({ error: '今日はもう灯をともしました' });
  await pool.query('insert into posts(id,u,t,at) values($1,$2,$3,$4)', [crypto.randomBytes(6).toString('hex'), req.me.id, t, now]);
  res.json({ ok: true });
}));

app.post('/api/posts/:id/light', auth, wrap(async (req, res) => {
  const { rows } = await pool.query('select u from posts where id = $1', [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: '見つかりません' });
  if (rows[0].u === req.me.id) return res.status(400).json({ error: '自分の灯りは灯せません' });
  await pool.query('insert into lights(post_id,member_id) values($1,$2) on conflict do nothing', [req.params.id, req.me.id]);
  res.json({ ok: true });
}));

init().then(() => app.listen(PORT, () => console.log('ともしび listening on ' + PORT)))
  .catch(e => { console.error(e); process.exit(1); });
