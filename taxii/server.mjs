import http from 'node:http';
import crypto from 'node:crypto';
import { isIP } from 'node:net';

/**
 * Minimal TAXII 2.1 server for the Babushka SOC lab.
 *
 * It exposes a single read-only collection of real public indicators:
 * - abuse.ch Feodo Tracker botnet C2 IPv4 addresses
 * - OpenPhish active phishing URLs
 *
 * Every collection endpoint requires `Authorization: Bearer <TAXII_TOKEN>`.
 * The server never invents indicators: if a public feed is unreachable the
 * last successfully fetched snapshot for that source is kept and the feed
 * error is reported by /healthz.
 */

const PORT = Number(process.env.PORT || 9000);
const TOKEN = String(process.env.TAXII_TOKEN || '').trim();
const COLLECTION_ID = String(process.env.TAXII_COLLECTION_ID || 'babushka-public-intel').trim();
const REFRESH_SECONDS = Math.max(60, Number(process.env.TAXII_REFRESH_SECONDS || 3600) || 3600);
const FEODO_URL = process.env.TAXII_FEODO_URL || 'https://feodotracker.abuse.ch/downloads/ipblocklist.json';
const OPENPHISH_URL = process.env.TAXII_OPENPHISH_URL || 'https://openphish.com/feed.txt';

const TAXII_MEDIA_TYPE = 'application/taxii+json;version=2.1';
const STIX_MEDIA_TYPE = 'application/stix+json;version=2.1';

if (!TOKEN) {
  console.error('TAXII_TOKEN is required; refusing to start an unauthenticated feed');
  process.exit(1);
}

function uuidFor(input) {
  const digest = crypto.createHash('sha1').update(`babushka-taxii:${input}`).digest();
  digest[6] = (digest[6] & 0x0f) | 0x50;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  const hex = digest.subarray(0, 16).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function parseDate(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  const raw = value.trim();
  // Feodo Tracker uses "YYYY-MM-DD HH:MM:SS" (UTC) and "YYYY-MM-DD" for last_online.
  const normalized = /^\d{4}-\d{2}-\d{2}$/.test(raw)
    ? `${raw}T00:00:00Z`
    : /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(raw)
      ? `${raw.replace(' ', 'T')}Z`
      : raw;
  const date = new Date(normalized);
  return Number.isFinite(date.getTime()) ? date : null;
}

function buildFeodoObjects(payload, fetchedIso) {
  if (!Array.isArray(payload)) throw new Error('Feodo Tracker response was not a JSON array');
  const objects = [];
  const seen = new Set();
  for (const raw of payload.slice(0, 5000)) {
    if (!raw || typeof raw !== 'object') continue;
    const ip = typeof raw.ip_address === 'string' ? raw.ip_address.trim() : '';
    if (!ip || isIP(ip) !== 4) continue;
    if (seen.has(ip)) continue;
    seen.add(ip);

    const firstSeen = (parseDate(raw.first_seen) ?? new Date(fetchedIso)).toISOString();
    const lastOnline = (parseDate(raw.last_online) ?? parseDate(raw.first_seen) ?? new Date(fetchedIso)).toISOString();
    const modified = lastOnline > firstSeen ? lastOnline : firstSeen;
    const malware = typeof raw.malware === 'string' && raw.malware.trim() ? raw.malware.trim() : 'unknown';
    const slug = malware.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    const port = Number.isInteger(raw.port) ? raw.port : undefined;
    const status = raw.status === 'online' ? 'online' : 'offline';

    objects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--${uuidFor(`feodo:${ip}`)}`,
      created: firstSeen,
      modified,
      name: `Feodo Tracker botnet C2 ${ip}${port !== undefined ? `:${port}` : ''} (${malware})`.slice(0, 250),
      description: `Known botnet command-and-control address tracked by abuse.ch Feodo Tracker. Status: ${status}. Country: ${raw.country ?? 'unknown'}. ASN: ${raw.as_name ?? raw.as_number ?? 'unknown'}.`,
      indicator_types: ['malicious-activity'],
      pattern: `[ipv4-addr:value = '${ip}']`,
      pattern_type: 'stix',
      pattern_version: '2.1',
      valid_from: firstSeen,
      labels: [
        'malicious-activity',
        'botnet-c2',
        'feodo-tracker',
        ...(slug ? [`malware:${slug}`] : []),
        `status:${status}`,
      ],
      external_references: [{ source_name: 'abuse.ch Feodo Tracker', url: 'https://feodotracker.abuse.ch/browse/' }],
      x_babushka_feed: 'feodo-tracker',
    });
  }
  return objects;
}

function buildOpenPhishObjects(text, fetchedIso) {
  const objects = [];
  const seen = new Set();
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.length > 2048 || line.includes("'")) continue;
    let parsed;
    try {
      parsed = new URL(line);
    } catch {
      continue;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
    if (seen.has(line)) continue;
    seen.add(line);
    if (seen.size > 3000) break;

    objects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--${uuidFor(`openphish:${line}`)}`,
      created: fetchedIso,
      modified: fetchedIso,
      name: `OpenPhish active phishing URL: ${parsed.hostname}`.slice(0, 250),
      description: 'URL currently listed on the public OpenPhish feed as a phishing site. Treat as context that requires analyst validation.',
      indicator_types: ['malicious-activity'],
      pattern: `[url:value = '${line}']`,
      pattern_type: 'stix',
      pattern_version: '2.1',
      valid_from: fetchedIso,
      labels: ['malicious-activity', 'phishing', 'openphish'],
      external_references: [{ source_name: 'OpenPhish', url: 'https://openphish.com/' }],
      x_babushka_feed: 'openphish',
    });
  }
  return objects;
}

let feodoObjects = [];
let openPhishObjects = [];
let objects = [];
let lastRefreshAt = null;
let refreshing = false;
const sourceState = {
  feodoTracker: { ok: null, count: 0, refreshedAt: null, error: null },
  openPhish: { ok: null, count: 0, refreshedAt: null, error: null },
};

function rebuildCollection() {
  objects = [...feodoObjects, ...openPhishObjects].sort(
    (a, b) => String(b.modified).localeCompare(String(a.modified)) || String(a.id).localeCompare(String(b.id)),
  );
}

async function fetchText(url, timeoutMs = 20000) {
  const response = await fetch(url, {
    headers: { accept: '*/*', 'user-agent': 'Babushka-TAXII/1.0' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.text();
}

async function refreshFeeds() {
  if (refreshing) return;
  refreshing = true;
  const fetchedIso = new Date().toISOString();
  try {
    const [feodo, phish] = await Promise.allSettled([
      fetchText(FEODO_URL).then((text) => buildFeodoObjects(JSON.parse(text), fetchedIso)),
      fetchText(OPENPHISH_URL).then((text) => buildOpenPhishObjects(text, fetchedIso)),
    ]);

    if (feodo.status === 'fulfilled') {
      feodoObjects = feodo.value;
      sourceState.feodoTracker = { ok: true, count: feodoObjects.length, refreshedAt: fetchedIso, error: null };
    } else {
      sourceState.feodoTracker = {
        ...sourceState.feodoTracker,
        ok: false,
        error: String(feodo.reason?.message ?? feodo.reason).slice(0, 300),
      };
      console.error(`[taxii] Feodo Tracker refresh failed: ${sourceState.feodoTracker.error}`);
    }

    if (phish.status === 'fulfilled') {
      openPhishObjects = phish.value;
      sourceState.openPhish = { ok: true, count: openPhishObjects.length, refreshedAt: fetchedIso, error: null };
    } else {
      sourceState.openPhish = {
        ...sourceState.openPhish,
        ok: false,
        error: String(phish.reason?.message ?? phish.reason).slice(0, 300),
      };
      console.error(`[taxii] OpenPhish refresh failed: ${sourceState.openPhish.error}`);
    }

    rebuildCollection();
    lastRefreshAt = fetchedIso;
    console.log(
      `[taxii] refresh complete: ${feodoObjects.length} Feodo Tracker IPs, ${openPhishObjects.length} OpenPhish URLs (${objects.length} STIX indicators)`,
    );
  } finally {
    refreshing = false;
  }
}

function collectionResource() {
  return {
    id: COLLECTION_ID,
    title: 'Babushka public threat intelligence',
    description:
      'Real public indicators from abuse.ch Feodo Tracker (botnet C2 IPv4) and OpenPhish (phishing URLs), refreshed periodically.',
    can_read: true,
    can_write: false,
    media_types: [STIX_MEDIA_TYPE],
  };
}

function sendJson(res, status, body, contentType = TAXII_MEDIA_TYPE, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': contentType,
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...extraHeaders,
  });
  res.end(payload);
}

function authorized(req) {
  const provided = req.headers.authorization;
  if (typeof provided !== 'string') return false;
  const expected = `Bearer ${TOKEN}`;
  if (provided.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(expected));
}

function safeDecode(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

function handleObjectsList(req, res, url) {
  let filtered = objects;
  const addedAfterRaw = url.searchParams.get('added_after');
  if (addedAfterRaw) {
    const addedAfter = Date.parse(addedAfterRaw);
    if (!Number.isFinite(addedAfter)) {
      sendJson(res, 400, { title: 'Invalid added_after timestamp', status: 400 });
      return;
    }
    filtered = filtered.filter((object) => Date.parse(object.modified) >= addedAfter);
  }

  const limitRaw = Number(url.searchParams.get('limit') ?? 500);
  const limit = Number.isFinite(limitRaw) ? Math.min(1000, Math.max(1, Math.trunc(limitRaw))) : 500;
  let offset = 0;
  const next = url.searchParams.get('next');
  if (next !== null && next !== '') {
    const parsed = Number(next);
    if (!Number.isInteger(parsed) || parsed < 0) {
      sendJson(res, 400, { title: 'Invalid next token', status: 400 });
      return;
    }
    offset = parsed;
  }

  const page = filtered.slice(offset, offset + limit);
  const more = offset + page.length < filtered.length;
  const body = { more, objects: page };
  if (more) body.next = String(offset + page.length);
  sendJson(res, 200, body);
}

function handleRequest(req, res) {
  const url = new URL(req.url || '/', 'http://localhost');

  if (url.pathname === '/healthz') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { title: 'Method Not Allowed', status: 405 }, 'application/json', { allow: 'GET' });
      return;
    }
    sendJson(
      res,
      200,
      {
        status: objects.length > 0 ? 'ok' : lastRefreshAt ? 'degraded' : 'starting',
        service: 'babushka-taxii',
        collectionId: COLLECTION_ID,
        objects: { total: objects.length, feodoTracker: feodoObjects.length, openPhish: openPhishObjects.length },
        refreshedAt: lastRefreshAt,
        refreshing,
        sources: sourceState,
      },
      'application/json',
    );
    return;
  }

  if (!authorized(req)) {
    sendJson(
      res,
      401,
      { title: 'Unauthorized', status: 401, description: 'A valid TAXII bearer token is required.' },
      TAXII_MEDIA_TYPE,
      { 'www-authenticate': 'Bearer realm="babushka-taxii"' },
    );
    return;
  }

  if (req.method !== 'GET') {
    sendJson(res, 405, { title: 'Method Not Allowed', status: 405 }, TAXII_MEDIA_TYPE, { allow: 'GET' });
    return;
  }

  const rawSegments = url.pathname.split('/').filter(Boolean);
  const segments = [];
  for (const raw of rawSegments) {
    const decoded = safeDecode(raw);
    if (decoded === null) {
      sendJson(res, 400, { title: 'Malformed URL encoding', status: 400 });
      return;
    }
    segments.push(decoded);
  }

  const host = typeof req.headers.host === 'string' && req.headers.host ? req.headers.host : `taxii:${PORT}`;
  const baseUrl = `http://${host}`;
  const apiRoot = `${baseUrl}/api/v1/`;

  // TAXII 2.1 discovery
  if (segments.length === 1 && segments[0] === 'taxii2') {
    sendJson(res, 200, {
      title: 'Babushka Public Threat Intelligence TAXII 2.1',
      description: 'Read-only collection of real public botnet C2 and phishing indicators for the Babushka SOC lab.',
      default: apiRoot,
      api_roots: [apiRoot],
    });
    return;
  }

  // API root (includes `collections` for the bundled Babushka client, plus the standard /collections/ route below)
  if (segments.length === 2 && segments[0] === 'api' && segments[1] === 'v1') {
    sendJson(res, 200, {
      title: 'Babushka Public Threat Intelligence',
      description: 'Real public indicators served with bearer-token authentication.',
      versions: [TAXII_MEDIA_TYPE],
      max_content_length: 10485760,
      collections: [collectionResource()],
    });
    return;
  }

  if (segments.length === 3 && segments[0] === 'api' && segments[1] === 'v1' && segments[2] === 'collections') {
    sendJson(res, 200, { collections: [collectionResource()] });
    return;
  }

  if (segments.length >= 4 && segments[0] === 'api' && segments[1] === 'v1' && segments[2] === 'collections') {
    if (segments[3] !== COLLECTION_ID) {
      sendJson(res, 404, { title: 'Collection Not Found', status: 404 });
      return;
    }
    // /api/v1/collections/{id}
    if (segments.length === 4) {
      sendJson(res, 200, collectionResource());
      return;
    }
    // /api/v1/collections/{id}/objects[/]
    if (segments.length === 5 && segments[4] === 'objects') {
      handleObjectsList(req, res, url);
      return;
    }
    // /api/v1/collections/{id}/objects/{objectId}
    if (segments.length === 6 && segments[4] === 'objects') {
      const object = objects.find((entry) => entry.id === segments[5]);
      if (!object) {
        sendJson(res, 404, { title: 'Object Not Found', status: 404 });
        return;
      }
      sendJson(res, 200, object);
      return;
    }
  }

  sendJson(res, 404, { title: 'Not Found', status: 404 });
}

const server = http.createServer((req, res) => {
  try {
    handleRequest(req, res);
  } catch (error) {
    console.error(`[taxii] request error: ${String(error?.message ?? error).slice(0, 300)}`);
    if (!res.headersSent) sendJson(res, 500, { title: 'Internal Server Error', status: 500 });
    else res.end();
  }
});
server.headersTimeout = 10000;
server.requestTimeout = 15000;
server.keepAliveTimeout = 5000;

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[taxii] listening on :${PORT} (collection ${COLLECTION_ID})`);
  refreshFeeds().catch((error) => console.error(`[taxii] initial refresh failed: ${String(error?.message ?? error)}`));
  setInterval(() => {
    refreshFeeds().catch((error) => console.error(`[taxii] refresh failed: ${String(error?.message ?? error)}`));
  }, REFRESH_SECONDS * 1000).unref();
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
