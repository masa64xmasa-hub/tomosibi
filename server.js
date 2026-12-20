const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const CODE = process.env.INVITE_CODE;           // 未設定なら誰でも参加可
const DB_URL = process.env.DATABASE_URL;
const MAX_MEMBERS = +process.env.MAX_MEMBERS || (CODE ? 20 : 500);
const TZ = process.env.TZ_NAME || 'Asia/Tokyo';
if (!DB_URL) { console.error('DATABASE_URL is required'); process.exit(1); }

const H = 3600000, BASE = 48 * H, EXT = 24 * H, KEEP = 3, HIDE_AT = 3;
const ICONS = ['tulip', 'cup', 'phones', 'leaf', 'moon', 'star', 'cat', 'fish', 'sun', 'cloud'];
const PROMPTS = ['今日いちばん嬉しかったこと', '最近おいしかったもの', 'いま聴いている曲', '今日見つけた小さなもの',
  '朝いちばんにしたこと', '最近ちょっと頑張ったこと', 'おすすめの場所', 'いま読んでいる本', '今日の空の様子',
  'ありがとうを伝えたい人', '最近笑ったこと', '今日のごはん', '休日の過ごし方', '最近覚えたこと', '懐かしい思い出'];

const pool = new Pool({ connectionString: DB_URL, ssl: /localhost|127\.0\.0\.1/.test(DB_URL) ? false : { rejectUnauthorized: false } });

async function init() {
  await pool.query(`
    create table if not exists members(
      id text primary key, n text unique not null, e text not null, token text unique not null);
    alter table members add column if not exists pin_hash text;
    alter table members add column if not exists bio text not null default '';
    create table if not exists posts(
      id text primary key, u text not null references members(id), t text not null, at bigint not null);
    alter table posts add column if not exists img text;
    create table if not exists lights(
      post_id text references posts(id) on delete cascade,
      member_id text references members(id),
      primary key(post_id, member_id));
    create table if not exists comments(
      id text primary key, post_id text references posts(id) on delete cascade,
      u text references members(id) on delete cascade, t text not null, at bigint not null);
    create table if not exists follows(
      a text references members(id) on delete cascade, b text references members(id) on delete cascade,
      primary key(a, b));
    create table if not exists mutes(
      a text references members(id) on delete cascade, b text references members(id) on delete cascade,
      primary key(a, b));
    create table if not exists reports(
      post_id text references posts(id) on delete cascade,
      member_id text references members(id) on delete cascade,
      primary key(post_id, member_id));
    create table if not exists notes(
      id bigserial primary key, to_m text references members(id) on delete cascade,
      text text not null, at bigint not null, seen boolean not null default false);`);
}

/* ---------- helpers ---------- */
const uid = () => crypto.randomBytes(6).toString('hex');
const life = p => p.at + BASE + p.l.length * EXT;
const kept = p => p.l.length >= KEEP;
const dayKey = ts => new Date(ts).toLocaleDateString('en-CA', { timeZone: TZ });
const norm = s => String(s || '').normalize('NFKC').trim().slice(0, 12);
const validPin = p => /^\d{4,8}$/.test(String(p || ''));
const q = (sql, p) => pool.query(sql, p).then(r => r.rows);

function hashPin(pin) {
  const salt = crypto.randomBytes(16);
  return salt.toString('hex') + ':' + crypto.scryptSync(String(pin), salt, 32).toString('hex');
}
function checkPin(pin, stored) {
  if (!stored) return false;
  const [s, h] = stored.split(':');
  const x = crypto.scryptSync(String(pin), Buffer.from(s, 'hex'), 32), y = Buffer.from(h, 'hex');
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function same(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

const buckets = new Map();
const recent = (key, ms) => {
  const now = Date.now(), l = (buckets.get(key) || []).filter(t => now - t < ms);
  buckets.set(key, l);
  return l;
};
const hit = (key, ms) => { const l = recent(key, ms); l.push(Date.now()); return l.length; };
setInterval(() => buckets.clear(), 60 * 60 * 1000);

const notify = (to, text) => pool.query('insert into notes(to_m,text,at) values($1,$2,$3)', [to, text, Date.now()]);

async function loadPosts() {
  return q(`
    select p.id, p.u, p.t, p.at::float8 as at, (p.img is not null) as hasimg,
      coalesce(array_agg(l.member_id) filter (where l.member_id is not null), '{}') as l
    from posts p left join lights l on l.post_id = p.id group by p.id`);
}
async function prune() {
  const now = Date.now(), rows = await loadPosts();
  const dead = rows.filter(p => !kept(p) && life(p) <= now).map(p => p.id);
  if (dead.length) await pool.query('delete from posts where id = any($1)', [dead]);
  return rows.filter(p => !dead.includes(p.id));
}
setInterval(() => prune().catch(console.error), 10 * 60 * 1000);

const wrap = fn => (req, res, next) => fn(req, res, next).catch(e => {
  console.error(e);
  res.status(500).json({ error: 'サーバーエラーです' });
});

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '450kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.get('/healthz', (req, res) => res.send('ok'));
app.get('/api/config', (req, res) => res.json({ open: !CODE }));

const auth = wrap(async (req, res, next) => {
  const token = (req.headers.authorization || '').replace(/^Bearer /, '');
  const rows = token ? await q('select * from members where token = $1', [token]) : [];
  if (!rows[0]) return res.status(401).json({ error: '認証が必要です' });
  req.me = rows[0];
  next();
});

/* ---------- account ---------- */
app.post('/api/join', wrap(async (req, res) => {
  if (hit('ip:' + req.ip, 10 * 60 * 1000) > 30) return res.status(429).json({ error: '時間をおいて試してください' });
  const { code, icon, pin } = req.body || {};
  const name = norm((req.body || {}).name);
  if (CODE && !same(code || '', CODE)) return res.status(403).json({ error: '合言葉が違います' });
  if (!name) return res.status(400).json({ error: '名前を入力してください' });
  if (!ICONS.includes(icon)) return res.status(400).json({ error: 'アイコンを選んでください' });
  if (!validPin(pin)) return res.status(400).json({ error: '暗証番号は数字4〜8桁です' });
  const cnt = await q('select count(*)::int as c from members');
  if (cnt[0].c >= MAX_MEMBERS) return res.status(403).json({ error: '定員に達しています' });
  const token = crypto.randomBytes(24).toString('hex');
  try {
    await pool.query('insert into members(id,n,e,token,pin_hash) values($1,$2,$3,$4,$5)', [uid(), name, icon, token, hashPin(pin)]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'その名前は使われています' });
    throw e;
  }
  res.json({ token });
}));

app.post('/api/login', wrap(async (req, res) => {
  const name = norm((req.body || {}).name), pin = (req.body || {}).pin;
  if (hit('ip:' + req.ip, 10 * 60 * 1000) > 30) return res.status(429).json({ error: '時間をおいて試してください' });
  const key = 'f:' + name;
  if (recent(key, 15 * 60 * 1000).length >= 5)
    return res.status(429).json({ error: '失敗が続いたため、15分ほど待ってください' });
  const rows = await q('select * from members where n = $1', [name]);
  if (!rows[0] || !checkPin(pin, rows[0].pin_hash)) {
    hit(key, 15 * 60 * 1000);
    return res.status(403).json({ error: '名前か暗証番号が違います' });
  }
  buckets.delete(key);
  res.json({ token: rows[0].token });
}));

app.post('/api/me', auth, wrap(async (req, res) => {
  const bio = String((req.body || {}).bio || '').trim().slice(0, 60);
  const icon = (req.body || {}).icon;
  if (!ICONS.includes(icon)) return res.status(400).json({ error: 'アイコンが正しくありません' });
  await pool.query('update members set bio=$1, e=$2 where id=$3', [bio, icon, req.me.id]);
  res.json({ ok: true });
}));

app.post('/api/me/pin', auth, wrap(async (req, res) => {
  const { oldPin, newPin } = req.body || {};
  if (!checkPin(oldPin, req.me.pin_hash)) return res.status(403).json({ error: '今の暗証番号が違います' });
  if (!validPin(newPin)) return res.status(400).json({ error: '暗証番号は数字4〜8桁です' });
  const token = crypto.randomBytes(24).toString('hex');
  await pool.query('update members set pin_hash=$1, token=$2 where id=$3', [hashPin(newPin), token, req.me.id]);
  res.json({ token });
}));

app.post('/api/me/delete', auth, wrap(async (req, res) => {
  if (!checkPin((req.body || {}).pin, req.me.pin_hash)) return res.status(403).json({ error: '暗証番号が違います' });
  const c = await pool.connect();
  try {
    await c.query('begin');
    await c.query('delete from posts where u = $1', [req.me.id]);
    await c.query('delete from lights where member_id = $1', [req.me.id]);
    await c.query('delete from members where id = $1', [req.me.id]);
    await c.query('commit');
  } catch (e) { await c.query('rollback'); throw e; } finally { c.release(); }
  res.json({ ok: true });
}));

/* ---------- state ---------- */
app.get('/api/state', auth, wrap(async (req, res) => {
  const now = Date.now(), me = req.me;
  const rows = await prune();
  const [members, reps, myReps, cms, fol, mut, notes] = await Promise.all([
    q('select id,n,e,bio from members order by n'),
    q('select post_id, count(*)::int as c from reports group by post_id'),
    q('select post_id from reports where member_id = $1', [me.id]),
    q('select id, post_id, u, t, at::float8 as at from comments order by at'),
    q('select b from follows where a = $1', [me.id]),
    q('select b from mutes where a = $1', [me.id]),
    q('select id, text, at::float8 as at, seen from notes where to_m = $1 order by id desc limit 40', [me.id])
  ]);
  const icon = Object.fromEntries(members.map(m => [m.id, m.e]));
  const repCount = Object.fromEntries(reps.map(r => [r.post_id, r.c]));
  const mine = new Set(myReps.map(r => r.post_id));
  const following = new Set(fol.map(r => r.b)), muted = new Set(mut.map(r => r.b));
  const byPost = {};
  cms.forEach(c => { (byPost[c.post_id] = byPost[c.post_id] || []).push({ id: c.id, u: c.u, t: c.t, age: now - c.at }); });

  const posts = rows
    .filter(p => !muted.has(p.u) && ((repCount[p.id] || 0) < HIDE_AT || p.u === me.id))
    .map(p => ({
      id: p.id, u: p.u, t: p.t, age: now - p.at, k: kept(p), hasImg: p.hasimg,
      ratio: kept(p) ? 1 : Math.min(1, Math.max(0, (life(p) - now) / (BASE + EXT * 2))),
      mine: p.l.includes(me.id), reported: mine.has(p.id),
      by: p.u === me.id ? p.l.map(id => icon[id]).filter(Boolean) : undefined,
      comments: byPost[p.id] || []
    })).sort((a, b) => a.age - b.age);

  const today = dayKey(now);
  res.json({
    me: { id: me.id, n: me.n, e: me.e, bio: me.bio },
    members: members.map(m => ({ ...m, following: following.has(m.id), muted: muted.has(m.id) })),
    posts,
    posted: rows.some(p => p.u === me.id && dayKey(p.at) === today),
    prompt: PROMPTS[Math.floor(Date.parse(today) / 86400000) % PROMPTS.length],
    unread: notes.filter(n => !n.seen).length,
    notes: notes.map(n => ({ id: n.id, text: n.text, age: now - n.at, seen: n.seen }))
  });
}));

app.post('/api/notes/seen', auth, wrap(async (req, res) => {
  await pool.query('update notes set seen = true where to_m = $1', [req.me.id]);
  res.json({ ok: true });
}));

/* ---------- posts ---------- */
app.post('/api/posts', auth, wrap(async (req, res) => {
  const t = String((req.body || {}).t || '').trim();
  const img = (req.body || {}).img || null;
  if (!t || t.length > 140) return res.status(400).json({ error: '1〜140文字で入力してください' });
  if (img && (typeof img !== 'string' || !img.startsWith('data:image/jpeg;base64,') || img.length > 340000))
    return res.status(400).json({ error: '画像が正しくありません' });
  const now = Date.now();
  const last = await q('select at::float8 as at from posts where u = $1 order by at desc limit 1', [req.me.id]);
  if (last[0] && dayKey(last[0].at) === dayKey(now)) return res.status(409).json({ error: '今日はもう灯をともしました' });
  await pool.query('insert into posts(id,u,t,at,img) values($1,$2,$3,$4,$5)', [uid(), req.me.id, t, now, img]);
  res.json({ ok: true });
}));

app.get('/api/posts/:id/img', auth, wrap(async (req, res) => {
  const r = await q('select img from posts where id = $1', [req.params.id]);
  if (!r[0] || !r[0].img) return res.status(404).json({ error: '見つかりません' });
  res.json({ img: r[0].img });
}));

app.delete('/api/posts/:id', auth, wrap(async (req, res) => {
  await pool.query('delete from posts where id = $1 and u = $2', [req.params.id, req.me.id]);
  res.json({ ok: true });
}));

app.post('/api/posts/:id/light', auth, wrap(async (req, res) => {
  const r = await q('select u from posts where id = $1', [req.params.id]);
  if (!r[0]) return res.status(404).json({ error: '見つかりません' });
  if (r[0].u === req.me.id) return res.status(400).json({ error: '自分の灯りは灯せません' });
  const ins = await pool.query('insert into lights(post_id,member_id) values($1,$2) on conflict do nothing', [req.params.id, req.me.id]);
  if (ins.rowCount) {
    await notify(r[0].u, req.me.n + 'さんがあなたの灯りを灯しました');
    const c = await q('select count(*)::int as c from lights where post_id = $1', [req.params.id]);
    if (c[0].c === KEEP) await notify(r[0].u, 'あなたの投稿が思い出に残りました');
  }
  res.json({ ok: true });
}));

app.post('/api/posts/:id/report', auth, wrap(async (req, res) => {
  const r = await q('select u from posts where id = $1', [req.params.id]);
  if (!r[0] || r[0].u === req.me.id) return res.status(400).json({ error: '通報できません' });
  await pool.query('insert into reports(post_id,member_id) values($1,$2) on conflict do nothing', [req.params.id, req.me.id]);
  res.json({ ok: true });
}));

/* ---------- comments ---------- */
app.post('/api/posts/:id/comments', auth, wrap(async (req, res) => {
  const t = String((req.body || {}).t || '').trim();
  if (!t || t.length > 80) return res.status(400).json({ error: '1〜80文字で入力してください' });
  const r = await q('select u from posts where id = $1', [req.params.id]);
  if (!r[0]) return res.status(404).json({ error: '見つかりません' });
  const n = await q('select count(*)::int as c from comments where u = $1 and at > $2', [req.me.id, Date.now() - 24 * H]);
  if (n[0].c >= 30) return res.status(429).json({ error: '返信は1日30件までです' });
  await pool.query('insert into comments(id,post_id,u,t,at) values($1,$2,$3,$4,$5)', [uid(), req.params.id, req.me.id, t, Date.now()]);
  if (r[0].u !== req.me.id) await notify(r[0].u, req.me.n + 'さんから返信が届きました');
  res.json({ ok: true });
}));

app.delete('/api/comments/:id', auth, wrap(async (req, res) => {
  await pool.query(`delete from comments c using posts p
    where c.id = $1 and p.id = c.post_id and (c.u = $2 or p.u = $2)`, [req.params.id, req.me.id]);
  res.json({ ok: true });
}));

/* ---------- people ---------- */
function toggle(table) {
  return wrap(async (req, res) => {
    if (req.params.id === req.me.id) return res.status(400).json({ error: '自分には使えません' });
    if ((req.body || {}).on) {
      const ok = await q('select 1 from members where id = $1', [req.params.id]);
      if (!ok[0]) return res.status(404).json({ error: '見つかりません' });
      await pool.query(`insert into ${table}(a,b) values($1,$2) on conflict do nothing`, [req.me.id, req.params.id]);
      if (table === 'follows') await notify(req.params.id, req.me.n + 'さんがあなたをフォローしました');
    } else {
      await pool.query(`delete from ${table} where a = $1 and b = $2`, [req.me.id, req.params.id]);
    }
    res.json({ ok: true });
  });
}
app.post('/api/members/:id/follow', auth, toggle('follows'));
app.post('/api/members/:id/mute', auth, toggle('mutes'));

init().then(() => app.listen(PORT, () => console.log('ともしび listening on ' + PORT)))
  .catch(e => { console.error(e); process.exit(1); });
