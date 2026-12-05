// "Worth it?" pagalbinė paslauga (Cloudflare Worker, nemokamas planas tinka).
//
// Ką daro:
//   GET /age?domain=pavyzdys.lt      -> {"created":"2015-03-12T00:00:00Z","source":"rdap"|"whois"}  (arba created: null)
//   GET /page?url=https://...        -> parduotuvės puslapio (arba sitemap.xml) tekstas (naršyklė pati to negali dėl CORS)
//   GET /reviews?domain=pavyzdys.lt  -> {"status":"ok","rating":4.3,"count":1234,"url":"https://www.trustpilot.com/review/..."}
//                                       status: ok | none (Trustpilot profilio nėra) | blocked (svetainė neatsakė) | parse (nepavyko perskaityti)
//
// Kaip paleisti:
//   1. dash.cloudflare.com -> Workers & Pages -> Create -> Create Worker -> Deploy
//   2. Edit code -> įklijuokite šį failą vietoj esamo kodo -> Deploy
//   3. Nukopijuokite adresą (https://xxx.yyy.workers.dev) ir įrašykite į index1.html kintamąjį API_BASE
//   (Pasirinktinai: Settings -> Variables -> ALLOW_ORIGIN = jūsų svetainės adresas, kad paslaugos nenaudotų kiti.)
//
// Atnaujinę šį failą turite jį iš naujo įkelti (Edit code -> Deploy), kitaip /reviews neveiks.
import { connect } from 'cloudflare:sockets';

const UA = 'Mozilla/5.0 (compatible; WorthItChecker/1.0)';
const MAX_BYTES = 1500000;

export default {
  async fetch(request, env) {
    const cors = {
      'Access-Control-Allow-Origin': (env && env.ALLOW_ORIGIN) || '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Vary': 'Origin'
    };
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (request.method !== 'GET') return new Response('Method not allowed', { status: 405, headers: cors });
    const url = new URL(request.url);
    try {
      if (url.pathname === '/page') return await handlePage(url.searchParams.get('url'), cors);
      if (url.pathname === '/age') return await handleAge(url.searchParams.get('domain'), cors);
      if (url.pathname === '/reviews') return await handleReviews(url.searchParams.get('domain'), cors);
      return new Response('Not found', { status: 404, headers: cors });
    } catch (e) {
      return new Response('Upstream error', { status: 502, headers: cors });
    }
  }
};

// ---------- apsauga: leidžiami tik viešo interneto domenų vardai ----------
function okHost(h) {
  h = String(h || '').toLowerCase();
  if (h.length > 253 || h === 'localhost') return false;
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(h)) return false;           // jokių IP, skliaustų, dvitaškių
  if (!/\.(?:[a-z]{2,}|xn--[a-z0-9-]+)$/.test(h)) return false;        // galūnė turi būti raidinė (ne 0x7f.1 ir pan.)
  if (/\.(?:local|internal|localhost|lan|home|corp|arpa)$/.test(h)) return false;
  return true;
}

function json(obj, status, headers) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, headers || {})
  });
}

// ---------- /page ----------
async function fetchPage(start) {
  let u = new URL(start);
  for (let i = 0; i < 4; i++) {
    if (!/^https?:$/.test(u.protocol) || !okHost(u.hostname) || (u.port && u.port !== '80' && u.port !== '443')) {
      throw new Error('blocked');
    }
    const r = await fetch(u.href, {
      redirect: 'manual',
      headers: { 'User-Agent': UA, 'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9', 'Accept-Language': 'lt,en;q=0.8' },
      signal: AbortSignal.timeout(8000)
    });
    const loc = r.headers.get('location');
    if (r.status >= 300 && r.status < 400 && loc) { u = new URL(loc, u); continue; }   // kiekviena nukreipimo grandis tikrinama iš naujo
    return r;
  }
  throw new Error('too many redirects');
}

async function readCapped(resp, max) {
  const reader = resp.body.getReader();
  const chunks = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    n += value.length;
    if (n >= max) { await reader.cancel(); break; }
  }
  return new Blob(chunks).text();
}

async function handlePage(raw, cors) {
  let u;
  try { u = new URL(raw); } catch (e) { return new Response('Bad url', { status: 400, headers: cors }); }
  const r = await fetchPage(u.href);
  const ct = r.headers.get('content-type') || '';
  if (!r.ok || !/html|xml|text\/plain/i.test(ct)) return new Response('Not readable', { status: 502, headers: cors });   // xml – sitemap.xml
  const text = await readCapped(r, MAX_BYTES);
  return new Response(text, {
    headers: Object.assign({ 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'public, max-age=300' }, cors)
  });
}

// ---------- /age ----------
function toIso(s) {
  s = String(s || '').trim();
  const m = s.match(/(\d{4})[-./](\d{2})[-./](\d{2})/);
  if (m) return m[1] + '-' + m[2] + '-' + m[3] + 'T00:00:00Z';
  const t = Date.parse(s);
  return isNaN(t) ? null : new Date(t).toISOString();
}

async function rdapCreated(domain) {
  const tld = domain.split('.').pop();
  const b = await (await fetch('https://data.iana.org/rdap/dns.json', { cf: { cacheTtl: 86400 }, signal: AbortSignal.timeout(6000) })).json();
  const sv = (b.services || []).find(x => x[0].includes(tld));
  const base = sv && sv[1].find(x => /^https:/.test(x));
  if (!base) return null;
  const r = await fetch(base.replace(/\/?$/, '/') + 'domain/' + encodeURIComponent(domain), { signal: AbortSignal.timeout(7000) });
  if (!r.ok) return null;
  const j = await r.json();
  const ev = (j.events || []).find(e => e.eventAction === 'registration');
  return ev ? toIso(ev.eventDate) : null;
}

async function whoisQuery(server, q) {
  const socket = connect({ hostname: server, port: 43 });
  const w = socket.writable.getWriter();
  await w.write(new TextEncoder().encode(q + '\r\n'));
  w.releaseLock();
  let timer;
  const timeout = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('timeout')), 6000); });
  try {
    return await Promise.race([new Response(socket.readable).text(), timeout]);
  } finally {
    clearTimeout(timer);
    try { await socket.close(); } catch (e) { /* jau uždarytas */ }
  }
}

function parseWhoisCreated(text) {
  const m = String(text || '').match(/^\s*(?:Registered|Registration Date|Registration Time|Creation Date|Created(?: On)?|Domain Registration Date)\s*:\s*(.+)$/im);
  return m ? toIso(m[1]) : null;
}

async function whoisCreated(domain) {
  const tld = domain.split('.').pop();
  const iana = await whoisQuery('whois.iana.org', tld);
  const m = iana.match(/^whois:\s*(\S+)/im);
  if (!m || !okHost(m[1])) return null;
  return parseWhoisCreated(await whoisQuery(m[1], domain));
}

async function handleAge(domain, cors) {
  domain = String(domain || '').toLowerCase().trim();
  if (!okHost(domain)) return json({ created: null, error: 'bad domain' }, 400, cors);
  let created = null, source = null;
  try { created = await rdapCreated(domain); if (created) source = 'rdap'; } catch (e) { /* bandome WHOIS */ }
  if (!created) {
    try { created = await whoisCreated(domain); if (created) source = 'whois'; } catch (e) { /* lieka null */ }
  }
  return json({ created, source }, 200, Object.assign({ 'Cache-Control': 'public, max-age=86400' }, cors));
}

// ---------- /reviews ----------
// Skaito viešą Trustpilot profilio puslapį (adresas visada tik trustpilot.com, todėl kitų serverių ši paslauga neliečia)
// ir iš jo struktūrinių duomenų (JSON-LD aggregateRating) paima įvertį bei atsiliepimų skaičių.
// Jei Trustpilot užblokuoja užklausą, grąžinama status:"blocked" – svetainė tai rodo kaip „Nežinoma“.
function findAgg(n, d) {
  if (!n || typeof n !== 'object' || d > 6) return null;
  if (Array.isArray(n)) {
    for (const x of n) { const r = findAgg(x, d + 1); if (r) return r; }
    return null;
  }
  const a = n.aggregateRating;
  if (a && typeof a === 'object') {
    const rv = parseFloat(a.ratingValue);
    const rc = parseInt(a.reviewCount != null ? a.reviewCount : a.ratingCount, 10);
    if (!isNaN(rv)) return { rating: rv, count: isNaN(rc) ? 0 : rc };
  }
  for (const k in n) {
    if (n[k] && typeof n[k] === 'object') { const r = findAgg(n[k], d + 1); if (r) return r; }
  }
  return null;
}

function parseTrustpilot(html) {
  const re = /<script[^>]*application\/ld\+json[^>]*>([\s\S]*?)<\/script>/gi;
  let m, best = null;
  while ((m = re.exec(html))) {
    let j;
    try { j = JSON.parse(m[1]); } catch (e) { continue; }
    best = findAgg(j, 0);
    if (best) break;
  }
  if (!best) {   // atsarginis kelias: puslapio duomenų JSON
    const ts = html.match(/"trustScore"\s*:\s*([0-5](?:\.\d+)?)/);
    const nr = html.match(/"numberOfReviews"\s*:\s*(?:\{\s*"total"\s*:\s*)?(\d+)/);
    if (ts && nr) best = { rating: parseFloat(ts[1]), count: parseInt(nr[1], 10) };
  }
  return best && best.rating >= 0 && best.rating <= 5 ? best : null;
}

async function handleReviews(domain, cors) {
  domain = String(domain || '').toLowerCase().trim().replace(/^www\./, '');
  if (!okHost(domain)) return json({ status: 'bad' }, 400, cors);
  const url = 'https://www.trustpilot.com/review/' + encodeURIComponent(domain);
  const cached = Object.assign({ 'Cache-Control': 'public, max-age=43200' }, cors);
  const r = await fetch(url, {
    headers: { 'User-Agent': UA, 'Accept': 'text/html', 'Accept-Language': 'en;q=0.8' },
    signal: AbortSignal.timeout(8000)
  });
  if (r.status === 404 || r.status === 410) return json({ status: 'none' }, 200, cached);
  if (!r.ok) return json({ status: 'blocked' }, 200, cors);
  let final;
  try { final = new URL(r.url || url); } catch (e) { final = new URL(url); }
  if (!/(^|\.)trustpilot\.com$/.test(final.hostname)) return json({ status: 'blocked' }, 200, cors);
  if (!/^\/review\//.test(final.pathname)) return json({ status: 'none' }, 200, cached);   // nukreipė į ne profilio puslapį
  const res = parseTrustpilot(await readCapped(r, MAX_BYTES));
  if (!res) return json({ status: 'parse' }, 200, cors);
  if (!res.count) return json({ status: 'none' }, 200, cached);
  return json({ status: 'ok', rating: res.rating, count: res.count, url: final.href }, 200, cached);
}
