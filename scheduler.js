// Automatización con J - scheduled posting
// A queue of videos that the owner approves, published at a chosen time to
// TikTok, Facebook Pages and YouTube. Data lives in Supabase (free plan):
// tables "accounts" and "queue" (see schema.sql) and a private bucket "videos".
// Long-lived tokens are encrypted with ENC_KEY before they are stored.
const crypto = require('crypto');
const fs = require('fs');

const E = process.env;
const SB = (E.SUPABASE_URL || '').replace(/\/$/, '');
const SB_KEY = E.SUPABASE_SERVICE_KEY;
const TT = 'https://open.tiktokapis.com/v2';
const FB = 'https://graph.facebook.com/v23.0';
const MB = 1024 * 1024;
const NETS = ['tiktok', 'facebook', 'youtube'];

function enabled() { return !!(SB && SB_KEY && E.ADMIN_KEY && E.ENC_KEY); }

// ---------- helpers ----------
const encKey = () => crypto.createHash('sha256').update(String(E.ENC_KEY)).digest();
function seal(text) {
  if (text == null) return null;
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', encKey(), iv);
  const out = Buffer.concat([c.update(String(text), 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), out].map(b => b.toString('base64')).join('.');
}
function open(blob) {
  if (!blob) return null;
  const [iv, tag, out] = blob.split('.').map(s => Buffer.from(s, 'base64'));
  const d = crypto.createDecipheriv('aes-256-gcm', encKey(), iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(out), d.final()]).toString('utf8');
}
function same(a, b) {
  const x = Buffer.from(String(a || '')), y = Buffer.from(String(b || ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function role(req) {
  const k = req.get('x-admin-key');
  if (k && same(k, E.ADMIN_KEY)) return 'admin';
  if (k && E.PROPOSE_KEY && same(k, E.PROPOSE_KEY)) return 'propose';
  return null;
}
function need(r) {
  return (req, res, next) => {
    if (!enabled()) return res.status(503).json({ error: 'Scheduled posting is not set up on the server yet.' });
    const got = role(req);
    if (got === 'admin' || (r === 'propose' && got === 'propose')) return next();
    res.status(401).json({ error: 'Wrong panel key.' });
  };
}

async function sb(path, opt = {}) {
  const r = await fetch(SB + '/rest/v1/' + path, {
    method: opt.method || 'GET',
    headers: { apikey: SB_KEY, Authorization: 'Bearer ' + SB_KEY, 'Content-Type': 'application/json',
               Prefer: opt.prefer || 'return=representation' },
    body: opt.body ? JSON.stringify(opt.body) : undefined
  });
  const t = await r.text();
  const d = t ? JSON.parse(t) : null;
  if (r.status >= 400) throw new Error('Database: ' + ((d && (d.message || d.error)) || r.status));
  return d;
}
async function ensureBucket() {
  await fetch(SB + '/storage/v1/bucket', {
    method: 'POST', headers: { apikey: SB_KEY, Authorization: 'Bearer ' + SB_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ id: 'videos', name: 'videos', public: false })
  }).catch(() => {});
}
async function putVideo(name, buf, type) {
  await ensureBucket();
  const r = await fetch(SB + '/storage/v1/object/videos/' + name, {
    method: 'POST', headers: { apikey: SB_KEY, Authorization: 'Bearer ' + SB_KEY, 'Content-Type': type, 'x-upsert': 'true' }, body: buf
  });
  if (r.status >= 400) throw new Error('Video storage: ' + (await r.text()).slice(0, 200));
}
async function getVideo(name) {
  const r = await fetch(SB + '/storage/v1/object/videos/' + name, { headers: { apikey: SB_KEY, Authorization: 'Bearer ' + SB_KEY } });
  if (r.status >= 400) throw new Error('Video not found in storage');
  return Buffer.from(await r.arrayBuffer());
}
async function delVideo(name) {
  await fetch(SB + '/storage/v1/object/videos/' + name, { method: 'DELETE', headers: { apikey: SB_KEY, Authorization: 'Bearer ' + SB_KEY } }).catch(() => {});
}
async function form(url, params) {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(params) });
  return r.json();
}
async function saveAccount(net, row) {
  await sb('accounts?on_conflict=network', { method: 'POST', prefer: 'resolution=merge-duplicates,return=minimal',
    body: Object.assign({ network: net, updated_at: new Date().toISOString() }, row) });
}
async function account(net) {
  const rows = await sb('accounts?network=eq.' + net + '&select=*');
  return rows && rows[0];
}

// ---------- tokens ----------
async function tiktokToken() {
  const a = await account('tiktok'); if (!a) throw new Error('TikTok is not connected');
  if (a.expires_at && new Date(a.expires_at) > new Date(Date.now() + 5 * 60000)) return open(a.token_enc);
  const d = await form(TT + '/oauth/token/', { client_key: E.TIKTOK_CLIENT_KEY, client_secret: E.TIKTOK_CLIENT_SECRET,
    grant_type: 'refresh_token', refresh_token: open(a.refresh_enc) });
  if (!d.access_token) throw new Error('TikTok sign-in expired. Connect TikTok again in the panel.');
  await saveAccount('tiktok', { token_enc: seal(d.access_token), refresh_enc: seal(d.refresh_token || open(a.refresh_enc)),
    expires_at: new Date(Date.now() + d.expires_in * 1000).toISOString() });
  return d.access_token;
}
async function youtubeToken() {
  const a = await account('youtube'); if (!a) throw new Error('YouTube is not connected');
  if (a.expires_at && new Date(a.expires_at) > new Date(Date.now() + 5 * 60000)) return open(a.token_enc);
  const d = await form('https://oauth2.googleapis.com/token', { client_id: E.GOOGLE_CLIENT_ID, client_secret: E.GOOGLE_CLIENT_SECRET,
    grant_type: 'refresh_token', refresh_token: open(a.refresh_enc) });
  if (!d.access_token) throw new Error('YouTube sign-in expired. Connect YouTube again in the panel.');
  await saveAccount('youtube', { token_enc: seal(d.access_token), expires_at: new Date(Date.now() + d.expires_in * 1000).toISOString() });
  return d.access_token;
}

// ---------- publishing ----------
async function postTikTok(item, buf, type) {
  const t = await tiktokToken();
  const H = { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json; charset=UTF-8' };
  const ci = await (await fetch(TT + '/post/publish/creator_info/query/', { method: 'POST', headers: H, body: '{}' })).json();
  const opts = (ci.data && ci.data.privacy_level_options) || [];
  let privacy = item.tiktok_privacy || 'PUBLIC_TO_EVERYONE';
  if (!opts.includes(privacy)) privacy = opts.includes('SELF_ONLY') ? 'SELF_ONLY' : opts[0];
  const size = buf.length;
  let chunk = size, count = 1;
  if (size > 64 * MB) { chunk = 10 * MB; count = Math.floor(size / chunk); }
  const init = await (await fetch(TT + '/post/publish/video/init/', { method: 'POST', headers: H, body: JSON.stringify({
    post_info: { title: (item.description || item.title || '').slice(0, 2200), privacy_level: privacy,
      disable_comment: false, disable_duet: false, disable_stitch: false },
    source_info: { source: 'FILE_UPLOAD', video_size: size, chunk_size: chunk, total_chunk_count: count } }) })).json();
  if (!init.data || !init.data.upload_url) throw new Error('TikTok: ' + ((init.error && (init.error.message || init.error.code)) || 'could not start'));
  for (let i = 0; i < count; i++) {
    const start = i * chunk, end = i === count - 1 ? size - 1 : start + chunk - 1;
    const put = await fetch(init.data.upload_url, { method: 'PUT', body: buf.subarray(start, end + 1),
      headers: { 'Content-Type': type, 'Content-Range': `bytes ${start}-${end}/${size}` } });
    if (put.status >= 400) throw new Error('TikTok upload failed (' + put.status + ')');
  }
  return { ok: true, id: init.data.publish_id, privacy };
}
async function postFacebook(item, buf, type) {
  const a = await account('facebook'); if (!a) throw new Error('Facebook is not connected');
  const t = open(a.token_enc), page = a.account_id;
  const dur = Number(item.duration || 0);
  if (dur && (dur < 3 || dur > 90)) {
    const f = new FormData();
    f.append('access_token', t); f.append('description', item.description || '');
    f.append('source', new Blob([buf], { type }), 'video.mp4');
    const d = await (await fetch('https://graph-video.facebook.com/v23.0/' + page + '/videos', { method: 'POST', body: f })).json();
    if (!d.id) throw new Error('Facebook: ' + ((d.error && d.error.message) || 'upload failed'));
    return { ok: true, id: d.id, kind: 'video' };
  }
  const start = await form(FB + '/' + page + '/video_reels', { upload_phase: 'start', access_token: t });
  if (!start.video_id) throw new Error('Facebook: ' + ((start.error && start.error.message) || 'could not start'));
  const up = await (await fetch('https://rupload.facebook.com/video-upload/v23.0/' + start.video_id, { method: 'POST',
    headers: { Authorization: 'OAuth ' + t, offset: '0', file_size: String(buf.length) }, body: buf })).json();
  if (!up.success) throw new Error('Facebook: ' + ((up.error && up.error.message) || 'upload failed'));
  const fin = await form(FB + '/' + page + '/video_reels', { upload_phase: 'finish', video_id: start.video_id,
    video_state: 'PUBLISHED', description: item.description || '', access_token: t });
  if (!fin.success) throw new Error('Facebook: ' + ((fin.error && fin.error.message) || 'could not publish'));
  return { ok: true, id: start.video_id, kind: 'reel' };
}
async function postYouTube(item, buf, type) {
  const t = await youtubeToken();
  const s = await fetch('https://www.googleapis.com/upload/youtube/v3/videos?uploadType=resumable&part=snippet,status', {
    method: 'POST', headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json; charset=UTF-8',
      'X-Upload-Content-Length': String(buf.length), 'X-Upload-Content-Type': type },
    body: JSON.stringify({ snippet: { title: (item.title || 'Video').slice(0, 100), description: item.description || '', categoryId: '22' },
      status: { privacyStatus: item.youtube_privacy || 'public', selfDeclaredMadeForKids: !!item.made_for_kids } }) });
  if (!s.ok) { const e = await s.json().catch(() => ({})); throw new Error('YouTube: ' + ((e.error && e.error.message) || s.status)); }
  const put = await fetch(s.headers.get('location'), { method: 'PUT', headers: { 'Content-Type': type }, body: buf });
  const d = await put.json().catch(() => ({}));
  if (!d.id) throw new Error('YouTube: ' + ((d.error && d.error.message) || 'upload failed'));
  return { ok: true, id: d.id, privacy: d.status && d.status.privacyStatus };
}
const POST = { tiktok: postTikTok, facebook: postFacebook, youtube: postYouTube };

let ticking = false;
async function tick() {
  if (ticking || !enabled()) return { skipped: true };
  ticking = true;
  const done = [];
  try {
    const due = await sb('queue?status=eq.approved&publish_at=lte.' + encodeURIComponent(new Date().toISOString()) + '&order=publish_at.asc&limit=3');
    for (const it of due || []) {
      // claim the item so a second wake-up does not post it twice
      const claimed = await sb('queue?id=eq.' + it.id + '&status=eq.approved', { method: 'PATCH', body: { status: 'publishing' } });
      if (!claimed || !claimed.length) continue;
      const results = Object.assign({}, it.results || {});
      let buf = null, failed = false;
      try { buf = await getVideo(it.video_path); } catch (e) { failed = true; results.error = e.message; }
      for (const net of buf ? (it.networks || []) : []) {
        if (results[net] && results[net].ok) continue;
        try { results[net] = await POST[net](it, buf, it.video_type || 'video/mp4'); }
        catch (e) { results[net] = { ok: false, error: e.message }; failed = true; }
      }
      await sb('queue?id=eq.' + it.id, { method: 'PATCH', prefer: 'return=minimal',
        body: { status: failed ? 'error' : 'done', results, finished_at: new Date().toISOString() } });
      if (!failed) await delVideo(it.video_path);
      done.push({ id: it.id, failed });
    }
  } finally { ticking = false; }
  return { done };
}

// ---------- routes ----------
module.exports = function mount(app, upload) {
  // Wake-up from the free GitHub clock. Safe to call by anyone: it only
  // publishes items the owner already approved whose time has come.
  app.all('/sched/tick', async (req, res) => {
    try { res.json(await tick()); } catch (e) { ticking = false; res.status(500).json({ error: e.message }); }
  });

  app.get('/sched/status', (req, res) => res.json({ enabled: enabled(),
    google: !!(E.GOOGLE_CLIENT_ID && E.GOOGLE_CLIENT_SECRET), facebook: !!E.FB_APP_SECRET }));

  app.get('/sched/accounts', need('admin'), async (req, res) => {
    try {
      const rows = await sb('accounts?select=network,name,account_id,updated_at');
      res.json({ accounts: rows, google_client_id: E.GOOGLE_CLIENT_ID || null });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  app.post('/sched/connect/tiktok', need('admin'), async (req, res) => {
    try {
      const d = await form(TT + '/oauth/token/', { client_key: E.TIKTOK_CLIENT_KEY, client_secret: E.TIKTOK_CLIENT_SECRET,
        code: req.body.code, grant_type: 'authorization_code', redirect_uri: E.REDIRECT_URI });
      if (!d.refresh_token) return res.status(400).json({ error: d.error_description || d.error || 'TikTok did not connect' });
      const u = await (await fetch(TT + '/user/info/?fields=display_name', { headers: { Authorization: 'Bearer ' + d.access_token } })).json();
      await saveAccount('tiktok', { account_id: d.open_id, name: (u.data && u.data.user && u.data.user.display_name) || 'TikTok',
        token_enc: seal(d.access_token), refresh_enc: seal(d.refresh_token), expires_at: new Date(Date.now() + d.expires_in * 1000).toISOString() });
      res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  app.post('/sched/connect/facebook', need('admin'), async (req, res) => {
    try {
      if (!E.FB_APP_SECRET) return res.status(400).json({ error: 'FB_APP_SECRET is missing in Render.' });
      const page = String(req.body.page_id || '');
      if (!/^[0-9]+$/.test(page)) return res.status(400).json({ error: 'Pick a Page.' });
      const ll = await (await fetch(FB + '/oauth/access_token?' + new URLSearchParams({ grant_type: 'fb_exchange_token',
        client_id: E.FB_APP_ID || '4514070968907664', client_secret: E.FB_APP_SECRET, fb_exchange_token: req.body.user_token }))).json();
      if (!ll.access_token) return res.status(400).json({ error: (ll.error && ll.error.message) || 'Facebook did not connect' });
      const p = await (await fetch(FB + '/' + page + '?fields=name,access_token&access_token=' + encodeURIComponent(ll.access_token))).json();
      if (!p.access_token) return res.status(400).json({ error: (p.error && p.error.message) || 'Could not get the Page permission' });
      await saveAccount('facebook', { account_id: page, name: p.name, token_enc: seal(p.access_token), refresh_enc: null, expires_at: null });
      res.json({ ok: true, name: p.name });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  app.post('/sched/connect/youtube', need('admin'), async (req, res) => {
    try {
      const d = await form('https://oauth2.googleapis.com/token', { client_id: E.GOOGLE_CLIENT_ID, client_secret: E.GOOGLE_CLIENT_SECRET,
        code: req.body.code, grant_type: 'authorization_code', redirect_uri: req.body.redirect_uri });
      if (!d.refresh_token) return res.status(400).json({ error: d.error_description || d.error || 'Google did not return a long-lived permission. Remove the app in your Google account and connect again.' });
      const c = await (await fetch('https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true', { headers: { Authorization: 'Bearer ' + d.access_token } })).json();
      const ch = (c.items || [])[0];
      await saveAccount('youtube', { account_id: ch ? ch.id : null, name: ch ? ch.snippet.title : 'YouTube',
        token_enc: seal(d.access_token), refresh_enc: seal(d.refresh_token), expires_at: new Date(Date.now() + d.expires_in * 1000).toISOString() });
      res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  app.delete('/sched/accounts/:net', need('admin'), async (req, res) => {
    if (!NETS.includes(req.params.net)) return res.status(400).json({ error: 'Unknown network' });
    try { await sb('accounts?network=eq.' + req.params.net, { method: 'DELETE', prefer: 'return=minimal' }); res.json({ ok: true }); }
    catch (e) { res.status(500).json({ error: e.message }); }
  });

  app.get('/sched/queue', need('admin'), async (req, res) => {
    try { res.json({ items: await sb('queue?select=*&order=publish_at.desc&limit=100') }); }
    catch (e) { res.status(500).json({ error: e.message }); }
  });

  // Add a video. It always waits for the owner's approval.
  app.post('/sched/queue', need('propose'), upload.single('video'), async (req, res) => {
    const f = req.file;
    try {
      if (!f) return res.status(400).json({ error: 'No video' });
      if (f.size > 50 * MB) return res.status(400).json({ error: 'Videos must be 50 MB or less on the free storage plan.' });
      const b = req.body;
      const nets = String(b.networks || '').split(',').filter(n => NETS.includes(n));
      if (!nets.length) return res.status(400).json({ error: 'Pick at least one network' });
      const when = new Date(b.publish_at);
      if (isNaN(when)) return res.status(400).json({ error: 'Pick a date and time' });
      const id = crypto.randomUUID();
      const type = f.mimetype || 'video/mp4';
      await putVideo(id + '.mp4', fs.readFileSync(f.path), type);
      const row = await sb('queue', { method: 'POST', body: { id, title: (b.title || '').slice(0, 100), description: b.description || '',
        networks: nets, publish_at: when.toISOString(), status: 'pending', video_path: id + '.mp4', video_type: type,
        duration: Number(b.duration) || null, made_for_kids: b.made_for_kids === 'true',
        tiktok_privacy: b.tiktok_privacy || null, youtube_privacy: b.youtube_privacy || 'public', results: {} } });
      res.json({ item: row[0] });
    } catch (e) { res.status(500).json({ error: e.message }); }
    finally { if (f) fs.unlink(f.path, () => {}); }
  });

  // One tap from the owner: approve (optionally with a new time or TikTok privacy)
  app.post('/sched/queue/:id/approve', need('admin'), async (req, res) => {
    try {
      const body = { status: 'approved', approved_at: new Date().toISOString() };
      if (req.body.publish_at) body.publish_at = new Date(req.body.publish_at).toISOString();
      if (req.body.tiktok_privacy) body.tiktok_privacy = req.body.tiktok_privacy;
      const r = await sb('queue?id=eq.' + encodeURIComponent(req.params.id) + '&status=in.(pending,error)', { method: 'PATCH', body });
      if (!r.length) return res.status(400).json({ error: 'This video can no longer be approved.' });
      res.json({ item: r[0] });
      if (new Date(r[0].publish_at) <= new Date()) tick().catch(() => {});
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  app.post('/sched/queue/:id/cancel', need('admin'), async (req, res) => {
    try {
      const r = await sb('queue?id=eq.' + encodeURIComponent(req.params.id) + '&status=in.(pending,approved,error)', { method: 'PATCH', body: { status: 'cancelled' } });
      if (!r.length) return res.status(400).json({ error: 'This video can no longer be cancelled.' });
      await delVideo(r[0].video_path);
      res.json({ ok: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });
};
module.exports.enabled = enabled;
