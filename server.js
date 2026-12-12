// Automatización con J - small server
// Keeps the TikTok client secret on the server and forwards requests to the
// official TikTok and Facebook APIs. For direct posts the browser keeps the tokens;
// scheduled posting (scheduler.js) stores encrypted tokens in Supabase.
const express = require('express');
const cors = require('cors');
const multer = require('multer');
const fs = require('fs');
const crypto = require('crypto');

const CLIENT_KEY = process.env.TIKTOK_CLIENT_KEY;
const CLIENT_SECRET = process.env.TIKTOK_CLIENT_SECRET;
const REDIRECT_URI = process.env.REDIRECT_URI;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || 'https://jesustiktokcuenta285-debug.github.io';
const PORT = process.env.PORT || 3000;
const API = 'https://open.tiktokapis.com/v2';
const SCOPES = 'user.info.basic,video.publish,video.upload';
const MB = 1024 * 1024;

const app = express();
app.use(cors({ origin: ALLOWED_ORIGIN }));
app.use(express.json());
const upload = multer({ dest: '/tmp', limits: { fileSize: 500 * MB } });

function bearer(req) {
  const h = req.get('authorization') || '';
  return h.startsWith('Bearer ') ? h.slice(7) : null;
}

async function tiktok(path, token, body) {
  const r = await fetch(API + path, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json; charset=UTF-8' },
    body: JSON.stringify(body || {})
  });
  return r.json();
}

app.get('/', (req, res) => res.json({ ok: true, app: 'Automatización con J' }));

// 1. Build the TikTok login link
app.get('/auth/url', (req, res) => {
  const state = crypto.randomBytes(16).toString('hex');
  const p = new URLSearchParams({
    client_key: CLIENT_KEY, scope: SCOPES, response_type: 'code', redirect_uri: REDIRECT_URI, state
  });
  res.json({ url: 'https://www.tiktok.com/v2/auth/authorize/?' + p.toString(), state });
});

// 2. Exchange the code for an access token
app.post('/auth/token', async (req, res) => {
  try {
    const r = await fetch(API + '/oauth/token/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_key: CLIENT_KEY, client_secret: CLIENT_SECRET, code: req.body.code,
        grant_type: 'authorization_code', redirect_uri: REDIRECT_URI
      })
    });
    const d = await r.json();
    if (!d.access_token) return res.status(400).json({ error: d.error_description || d.error || 'token_error' });
    res.json({ access_token: d.access_token, expires_in: d.expires_in, open_id: d.open_id, scope: d.scope });
  } catch (e) { res.status(500).json({ error: String(e) }); }
});

// 3. Creator info (nickname, allowed privacy options, interaction settings)
app.post('/creator-info', async (req, res) => {
  const t = bearer(req); if (!t) return res.status(401).json({ error: 'no_token' });
  try { res.json(await tiktok('/post/publish/creator_info/query/', t)); }
  catch (e) { res.status(500).json({ error: String(e) }); }
});

// 4. Publish a video (FILE_UPLOAD, direct post)
app.post('/publish', upload.single('video'), async (req, res) => {
  const t = bearer(req); if (!t) return res.status(401).json({ error: 'no_token' });
  const file = req.file; if (!file) return res.status(400).json({ error: 'no_video' });
  try {
    const size = file.size;
    let chunk = size, count = 1;
    if (size > 64 * MB) { chunk = 10 * MB; count = Math.floor(size / chunk); }
    const f = req.body;
    const init = await tiktok('/post/publish/video/init/', t, {
      post_info: {
        title: f.title || '',
        privacy_level: f.privacy_level,
        disable_comment: f.disable_comment === 'true',
        disable_duet: f.disable_duet === 'true',
        disable_stitch: f.disable_stitch === 'true',
        brand_content_toggle: f.brand_content_toggle === 'true',
        brand_organic_toggle: f.brand_organic_toggle === 'true'
      },
      source_info: { source: 'FILE_UPLOAD', video_size: size, chunk_size: chunk, total_chunk_count: count }
    });
    if (!init.data || !init.data.upload_url) return res.status(400).json(init);
    const fd = fs.openSync(file.path, 'r');
    try {
      for (let i = 0; i < count; i++) {
        const start = i * chunk;
        const end = i === count - 1 ? size - 1 : start + chunk - 1;
        const buf = Buffer.alloc(end - start + 1);
        fs.readSync(fd, buf, 0, buf.length, start);
        const put = await fetch(init.data.upload_url, {
          method: 'PUT',
          headers: { 'Content-Type': file.mimetype || 'video/mp4', 'Content-Length': String(buf.length),
                     'Content-Range': `bytes ${start}-${end}/${size}` },
          body: buf
        });
        if (put.status >= 400) return res.status(400).json({ error: 'upload_failed', status: put.status });
      }
    } finally { fs.closeSync(fd); fs.unlink(file.path, () => {}); }
    res.json({ publish_id: init.data.publish_id });
  } catch (e) { res.status(500).json({ error: String(e) }); }
});

// 5. Check the post status
app.post('/status', async (req, res) => {
  const t = bearer(req); if (!t) return res.status(401).json({ error: 'no_token' });
  try { res.json(await tiktok('/post/publish/status/fetch/', t, { publish_id: req.body.publish_id })); }
  catch (e) { res.status(500).json({ error: String(e) }); }
});


// ---------- Facebook Pages (Reels and videos) ----------
// The browser signs in with Facebook and sends the Page token with each
// request. Nothing is stored here.
const FB = 'https://graph.facebook.com/v23.0';

async function fbPost(url, params) {
  const r = await fetch(url, { method: 'POST', body: new URLSearchParams(params) });
  return r.json();
}

// Publish a Reel or a regular video to a Facebook Page
app.post('/fb/publish', upload.single('video'), async (req, res) => {
  const t = bearer(req); if (!t) return res.status(401).json({ error: { message: 'no_token' } });
  const file = req.file; if (!file) return res.status(400).json({ error: { message: 'no_video' } });
  const pageId = String(req.body.page_id || '');
  if (!/^[0-9]+$/.test(pageId)) { fs.unlink(file.path, () => {}); return res.status(400).json({ error: { message: 'bad_page' } }); }
  const description = req.body.description || '';
  try {
    if (req.body.kind === 'video') {
      const form = new FormData();
      form.append('access_token', t);
      form.append('description', description);
      form.append('source', new Blob([fs.readFileSync(file.path)], { type: file.mimetype || 'video/mp4' }), file.originalname || 'video.mp4');
      const r = await fetch('https://graph-video.facebook.com/v23.0/' + pageId + '/videos', { method: 'POST', body: form });
      const d = await r.json();
      if (!d.id) return res.status(400).json(d);
      return res.json({ video_id: d.id, kind: 'video' });
    }
    // Reel: start, upload, finish
    const start = await fbPost(FB + '/' + pageId + '/video_reels', { upload_phase: 'start', access_token: t });
    if (!start.video_id) return res.status(400).json(start);
    const up = await fetch('https://rupload.facebook.com/video-upload/v23.0/' + start.video_id, {
      method: 'POST',
      headers: { Authorization: 'OAuth ' + t, offset: '0', file_size: String(file.size) },
      body: fs.readFileSync(file.path)
    });
    const upd = await up.json();
    if (!upd.success) return res.status(400).json(upd.error ? upd : { error: { message: 'upload_failed' } });
    const fin = await fbPost(FB + '/' + pageId + '/video_reels', {
      upload_phase: 'finish', video_id: start.video_id, video_state: 'PUBLISHED', description, access_token: t
    });
    if (!fin.success) return res.status(400).json(fin);
    res.json({ video_id: start.video_id, kind: 'reel' });
  } catch (e) { res.status(500).json({ error: { message: String(e) } }); }
  finally { fs.unlink(file.path, () => {}); }
});

// Check how a Facebook video is doing
app.post('/fb/status', async (req, res) => {
  const t = bearer(req); if (!t) return res.status(401).json({ error: { message: 'no_token' } });
  const id = String(req.body.video_id || '');
  if (!/^[0-9]+$/.test(id)) return res.status(400).json({ error: { message: 'bad_video' } });
  try {
    const r = await fetch(FB + '/' + id + '?fields=status,permalink_url&access_token=' + encodeURIComponent(t));
    res.json(await r.json());
  } catch (e) { res.status(500).json({ error: { message: String(e) } }); }
});

// Scheduled posting (queue + approval). Only active once Supabase keys are set.
require('./scheduler')(app, upload);

app.listen(PORT, () => console.log('Automatización con J server on port ' + PORT));
