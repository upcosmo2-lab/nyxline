const crypto = require('crypto');

const OWNER_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEACthmIpIbinYVEakwVgih8kAeq+NCKobx7fR7mEX/xfM=
-----END PUBLIC KEY-----`;
const REVOKED_EMPLOYEE_IDS = [];

function checkEmployeeKey(key) {
  const m = /^NYX-EMPLOYEE-([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(String(key || '').trim());
  if (!m) return null;
  try {
    if (!crypto.verify(null, Buffer.from(m[1]), crypto.createPublicKey(OWNER_PUBLIC_KEY), Buffer.from(m[2], 'base64url'))) return null;
    const p = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf8'));
    if (p.t !== 'employee' || !p.id || REVOKED_EMPLOYEE_IDS.includes(p.id)) return null;
    return p;
  } catch { return null; }
}

async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') { try { return JSON.parse(req.body); } catch { return {}; } }
  let raw = '';
  for await (const c of req) { raw += c; if (raw.length > 4096) break; }
  try { return JSON.parse(raw); } catch { return {}; }
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (req.method !== 'POST') { res.statusCode = 405; return res.end(JSON.stringify({ ok: false, error: 'Use POST.' })); }

  const body = await readBody(req);
  const key = String(body.key || '').trim();
  if (!/^NYX-EMPLOYEE-/.test(key)) { res.statusCode = 400; return res.end(JSON.stringify({ ok: false, error: 'Employee keys start with NYX-EMPLOYEE-.' })); }
  const p = checkEmployeeKey(key);
  if (!p) { res.statusCode = 403; return res.end(JSON.stringify({ ok: false, error: 'That employee key isn\u2019t valid. Copy the whole key, including the part after the dot.' })); }

  const token = process.env.EMPLOYEE_GH_TOKEN, repo = process.env.EMPLOYEE_REPO;
  if (!token || !repo) { res.statusCode = 503; return res.end(JSON.stringify({ ok: false, error: 'Your key is valid, but the employee download isn\u2019t set up yet. Ask your Nyxline lead.' })); }

  const gh = (path, extra) => fetch('https://api.github.com/repos/' + repo + path, Object.assign({ headers: { Authorization: 'Bearer ' + token, 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'nyxline-site', Accept: 'application/vnd.github+json' } }, extra || {}));
  try {
    const rel = await gh('/releases/latest');
    if (!rel.ok) throw new Error('release ' + rel.status);
    const data = await rel.json();
    const asset = (data.assets || []).find(a => /\.zip$/i.test(a.name)) || (data.assets || [])[0];
    if (!asset) throw new Error('no asset');
    const dl = await gh('/releases/assets/' + asset.id, { redirect: 'manual', headers: { Authorization: 'Bearer ' + token, 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'nyxline-site', Accept: 'application/octet-stream' } });
    const url = dl.headers.get('location');
    if (!url) throw new Error('asset ' + dl.status);
    return res.end(JSON.stringify({ ok: true, url, name: asset.name, version: data.tag_name || '', who: p.n || '' }));
  } catch (e) {
    console.error('employee download failed', e && e.message);
    res.statusCode = 502;
    return res.end(JSON.stringify({ ok: false, error: 'Your key is valid, but the download couldn\u2019t be fetched. Try again in a minute.' }));
  }
};
