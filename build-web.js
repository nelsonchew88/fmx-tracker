// Builds site/index.html: a static snapshot of the FMX live tracker that any browser can open.
// It runs the same BigQuery queries as the live tracker (queries/*.sql), using this laptop's
// gcloud sign-in, and puts the rows and page.html into one file.
//
// usage:
//   node build-web.js                       -> site/index.html, open to anyone who has the file or link
//   node build-web.js --password "xxxx"     -> same, but the content is encrypted; viewers must type the password
//   node build-web.js --from-json <folder>  -> use saved <id>.json rows instead of querying (for testing)
// The password can also come from the FMX_PAGE_PASSWORD environment variable.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const HERE = __dirname;
const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
const password = opt('--password') || process.env.FMX_PAGE_PASSWORD || '';
const fromJson = opt('--from-json');
const outFile = opt('--out') || path.join(HERE, 'site', 'index.html');
const IDS = ['open_orders', 'daily_picks', 'stock_levels', 'staging_trend', 'stock_match', 'lead_time', 'clearance', 'containers', 'rack_space'];
const PROJECT = 'jj-sync-510223';
const ITER = 250000;

// In GitHub's cloud the sign-in is a read-only Google service account key, given in GCP_SA_KEY.
async function serviceAccountToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const unsigned = enc({ alg: 'RS256', typ: 'JWT' }) + '.' + enc({ iss: sa.client_email, scope: 'https://www.googleapis.com/auth/bigquery.readonly https://www.googleapis.com/auth/cloud-platform.read-only', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 });
  const sig = crypto.createSign('RSA-SHA256').update(unsigned).sign(sa.private_key).toString('base64url');
  const r = await (await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: unsigned + '.' + sig }),
  })).json();
  if (!r.access_token) throw new Error('Google service account sign-in failed: ' + (r.error_description || r.error || 'no token'));
  return r.access_token;
}

async function getToken() {
  if (process.env.GCP_SA_KEY) return serviceAccountToken(JSON.parse(process.env.GCP_SA_KEY));
  const adc = JSON.parse(fs.readFileSync(path.join(process.env.APPDATA, 'gcloud', 'application_default_credentials.json'), 'utf8'));
  const r = await (await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: adc.client_id, client_secret: adc.client_secret, refresh_token: adc.refresh_token, grant_type: 'refresh_token' }),
  })).json();
  if (!r.access_token) throw new Error('Google sign-in failed: ' + (r.error || 'no token') + '. Run: gcloud auth application-default login');
  return r.access_token;
}

async function runQuery(token, sql) {
  const H = { authorization: 'Bearer ' + token, 'content-type': 'application/json' };
  let r = await (await fetch(`https://bigquery.googleapis.com/bigquery/v2/projects/${PROJECT}/queries`, {
    method: 'POST', headers: H, body: JSON.stringify({ query: sql, useLegacySql: false, timeoutMs: 120000, maxResults: 5000 }),
  })).json();
  if (r.error) throw new Error(JSON.stringify(r.error));
  const job = r.jobReference;
  let rows = r.rows || [];
  let fields = r.schema ? r.schema.fields.map((f) => f.name) : null;
  while (!r.jobComplete || r.pageToken) {
    const u = `https://bigquery.googleapis.com/bigquery/v2/projects/${PROJECT}/queries/${job.jobId}?location=${job.location}&maxResults=5000` + (r.pageToken ? `&pageToken=${r.pageToken}` : '');
    r = await (await fetch(u, { headers: H })).json();
    if (r.error) throw new Error(JSON.stringify(r.error));
    if (r.schema) fields = r.schema.fields.map((f) => f.name);
    if (r.jobComplete && r.rows) rows = rows.concat(r.rows);
    if (r.jobComplete && !r.pageToken) break;
  }
  return rows.map((x) => Object.fromEntries(x.f.map((c, i) => [fields[i], c.v])));
}

function encrypt(text, pw) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(pw, salt, ITER, 32, 'sha256');
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(text, 'utf8'), c.final(), c.getAuthTag()]);
  return { enc: 1, iter: ITER, salt: salt.toString('base64'), iv: iv.toString('base64'), ct: ct.toString('base64') };
}

function decrypt(blob, pw) {
  const key = crypto.pbkdf2Sync(pw, Buffer.from(blob.salt, 'base64'), blob.iter, 32, 'sha256');
  const buf = Buffer.from(blob.ct, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(blob.iv, 'base64'));
  d.setAuthTag(buf.subarray(buf.length - 16));
  return Buffer.concat([d.update(buf.subarray(0, buf.length - 16)), d.final()]).toString('utf8');
}

// The page text and queries go to GitHub only encrypted (src.enc.json), so the public project shows nothing readable.
//   node build-web.js --pack-src src.enc.json     (on this laptop, after changing page.html or a query)
//   node build-web.js --src-enc src.enc.json      (in GitHub's cloud: build from the encrypted copy)
const packSrc = opt('--pack-src');
const srcEnc = opt('--src-enc');
let SRC = null;
if (packSrc) {
  if (!password) { console.error('A password is needed to pack the source.'); process.exit(1); }
  const queries = Object.fromEntries(IDS.map((id) => [id, fs.readFileSync(path.join(HERE, 'queries', id + '.sql'), 'utf8')]));
  fs.writeFileSync(packSrc, JSON.stringify(encrypt(JSON.stringify({ page: fs.readFileSync(path.join(HERE, 'page.html'), 'utf8'), queries }), password)));
  console.log('Packed page.html and ' + IDS.length + ' queries into ' + packSrc);
  process.exit(0);
}
if (srcEnc) SRC = JSON.parse(decrypt(JSON.parse(fs.readFileSync(srcEnc, 'utf8')), password));
const readQuery = (id) => (SRC ? SRC.queries[id] : fs.readFileSync(path.join(HERE, 'queries', id + '.sql'), 'utf8'));
const readPage = () => (SRC ? SRC.page : fs.readFileSync(path.join(HERE, 'page.html'), 'utf8'));

(async () => {
  const data = {};
  if (fromJson) {
    for (const id of IDS) data[id] = JSON.parse(fs.readFileSync(path.join(fromJson, id + '.json'), 'utf8'));
  } else {
    const token = await getToken();
    for (const id of IDS) {
      data[id] = await runQuery(token, readQuery(id));
      console.log(id.padEnd(14), data[id].length, 'rows');
    }
  }
  // The web copy is a snapshot, so drop the two places where the live page says "live".
  // Fonts are not secret: they go into the shell from the fonts folder, so the password screen uses them too.
  const ff = (name, file, w) => '@font-face{font-family:"' + name + '";font-weight:' + w + ';font-display:swap;src:url(data:font/woff2;base64,' + fs.readFileSync(path.join(HERE, 'fonts', file)).toString('base64') + ') format("woff2")}';
  const fonts = [ff('FX Sans', 'ibm-plex-sans-latin.woff2', '100 700'), ff('FX Serif', 'source-serif-4-latin.woff2', '200 900')];
  const page = readPage()
    .replace(/@font-face\{[^}]*\}\n?/g, (m) => { fonts.push(m.trim()); return ''; })
    .replace('live from BigQuery', 'snapshot from BigQuery')
    .replace(/Every figure runs live on BigQuery[^<]*/, 'This copy holds the figures as they were at the snapshot time shown at the top of the page.');
  // The Refresh button's GitHub key travels only inside the encrypted payload, so only people with the password get it.
  const refresh = password && process.env.FMX_REFRESH_TOKEN ? { repo: process.env.FMX_REPO || 'nelsonchew88/fmx-tracker', workflow: 'refresh.yml', token: process.env.FMX_REFRESH_TOKEN } : null;
  const payload = JSON.stringify({ page, data, generated: new Date().toISOString(), refresh });
  const blob = password ? encrypt(payload, password) : { enc: 0, plain: Buffer.from(payload, 'utf8').toString('base64') };
  const shell = fs.readFileSync(path.join(HERE, 'shell.html'), 'utf8');
  const html = shell.replace('/*FONTS*/', fonts.join('\n')).replace('/*BLOB*/null', JSON.stringify(blob));
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  fs.writeFileSync(outFile, html);
  console.log('Wrote ' + path.relative(HERE, outFile) + ' (' + Math.round(html.length / 1024) + ' KB, ' + (password ? 'password protected' : 'NOT password protected') + ')');
})().catch((e) => { console.error(e.message || e); process.exit(1); });
