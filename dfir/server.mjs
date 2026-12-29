// Lightweight DFIR API wrapper around the Velociraptor server.
// It shells out to the Velociraptor CLI with a server-generated API client
// config and exposes a small, read-only/allow-listed HTTP surface to Babushka.
// No arbitrary VQL is accepted from callers: only fixed queries and an
// allow-list of collection artifacts can be executed.
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';

const PORT = Number(process.env.PORT || 9010);
const TOKEN = process.env.DFIR_TOKEN || '';
const VELOX_BIN = process.env.VELOX_BIN || '/usr/local/bin/velociraptor';
const API_CONFIG = process.env.VELOX_API_CONFIG || '/velociraptor/api.config.yaml';
const DATA_FILE = process.env.DFIR_DATA_FILE || '/velociraptor/dfir-collections.json';
const MAX_OUTPUT = 24 * 1024 * 1024;

if (!TOKEN) {
  console.error('dfir: DFIR_TOKEN is required; refusing to start without authentication');
  process.exit(1);
}

const ARTIFACTS = {
  'Generic.Client.Info': { label: 'Host profile and interrogate details', category: 'system' },
  'Linux.Sys.Users': { label: 'Local user accounts', category: 'accounts' },
  'Linux.Sys.Groups': { label: 'Local groups and membership', category: 'accounts' },
  'Linux.Sys.Pslist': { label: 'Running processes with command lines', category: 'process' },
  'Linux.Network.Netstat': { label: 'Listening sockets and network connections', category: 'network' },
  'Linux.Sys.Crontab': { label: 'Scheduled cron jobs', category: 'persistence' },
  'Linux.Sys.Services': { label: 'System services and init units', category: 'persistence' },
  'Linux.Sys.LastUserLogin': { label: 'Last login records', category: 'accounts' },
  'Linux.Sys.BashHistory': { label: 'Shell history files', category: 'activity' },
  'Linux.Sys.SUID': { label: 'SUID/SGID binaries', category: 'privilege' },
  'Linux.Users.InteractiveUsers': { label: 'Accounts with interactive shells', category: 'accounts' },
  'Linux.Users.RootUsers': { label: 'Accounts with UID 0', category: 'accounts' },
};

const CLIENT_ID_RE = /^C\.[A-Za-z0-9]{6,32}$/;
const FLOW_ID_RE = /^F\.[A-Za-z0-9]{6,32}$/;

function log(level, message, extra = {}) {
  console.log(JSON.stringify({ ts: new Date().toISOString(), level, message, ...extra }));
}

function runVelox(args, timeoutMs = 45000) {
  return new Promise((resolve, reject) => {
    execFile(VELOX_BIN, ['--nobanner', '--api_config', API_CONFIG, ...args], {
      timeout: timeoutMs,
      maxBuffer: MAX_OUTPUT,
      windowsHide: true,
    }, (error, stdout, stderr) => {
      if (error) {
        reject(new Error((stderr || error.message || 'velociraptor command failed').trim().slice(0, 600)));
        return;
      }
      resolve(stdout);
    });
  });
}

async function query(vql, timeoutMs = 45000) {
  const stdout = await runVelox(['query', vql, '--format', 'json'], timeoutMs);
  const text = stdout.trim();
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch (error) {
    throw new Error(`invalid JSON from Velociraptor: ${error.message}`);
  }
}

function vqlString(value) {
  return `'${String(value).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

function loadCollections() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveCollections(items) {
  try {
    fs.writeFileSync(DATA_FILE, JSON.stringify(items.slice(0, 500), null, 2));
  } catch (error) {
    log('warn', 'failed to persist collections', { error: error.message });
  }
}

function mapClient(row) {
  const os = row.os_info || {};
  return {
    id: row.client_id,
    hostname: os.hostname || row.hostname || row.client_id,
    system: os.system || row.os || 'unknown',
    release: os.release || row.platform || '',
    architecture: os.machine || row.architecture || '',
    fqdn: os.fqdn || '',
    ip: row.last_ip || '',
    labels: row.labels || [],
    agentVersion: row.agent_information?.version || '',
    firstSeenAt: row.first_seen_at ? new Date(row.first_seen_at * 1000).toISOString() : null,
    lastSeenAt: row.last_seen_at ? new Date(Math.floor(row.last_seen_at / 1000)).toISOString() : null,
    lastInterrogateFlowId: row.last_interrogate_flow_id || null,
  };
}

function mapFlow(row) {
  const req = row.request || {};
  return {
    flowId: row.session_id,
    clientId: req.client_id || row.client_id || '',
    state: row.state || 'UNKNOWN',
    artifacts: req.artifacts || [],
    creator: req.creator || '',
    createdAt: row.create_time || row.created_at || null,
    startedAt: row.start_time || null,
    completedAt: row.complete_time || null,
    activeTime: row.active_time || null,
    totalCollectedRows: row.total_collected_rows ?? null,
  };
}

async function listClients() {
  const rows = await query('SELECT * FROM clients()');
  return rows.map(mapClient).sort((a, b) => a.hostname.localeCompare(b.hostname));
}

async function listFlows(clientId) {
  const rows = await query(`SELECT * FROM flows(client_id=${vqlString(clientId)})`);
  return rows.map(mapFlow).sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
}

async function fetchResults(clientId, flowId, artifact, limit = 500) {
  // Artifacts that declare named sources (for example Generic.Client.Info ->
  // BasicInformation/LinuxInfo/DetailedInfo) only return rows when the source
  // is passed explicitly. Look up the sources Velociraptor recorded for this
  // flow first, then query each one.
  let sources = [];
  try {
    const flowRows = await query(
      `SELECT artifacts_with_results FROM flows(client_id=${vqlString(clientId)}) WHERE session_id=${vqlString(flowId)} LIMIT 1`,
    );
    const entries = flowRows?.[0]?.artifacts_with_results || [];
    sources = entries
      .filter((entry) => entry === artifact || String(entry).startsWith(`${artifact}/`))
      .map((entry) => String(entry).slice(artifact.length).replace(/^\//, ''))
      .filter(Boolean);
  } catch (error) {
    log('warn', 'failed to read flow artifacts_with_results; using default source', { clientId, flowId, error: error.message });
  }
  if (sources.length === 0) {
    return query(
      `SELECT * FROM flow_results(client_id=${vqlString(clientId)}, flow_id=${vqlString(flowId)}, artifact=${vqlString(artifact)}) LIMIT ${Number(limit)}`,
    );
  }
  const perSource = Math.max(1, Math.floor(Number(limit) / sources.length));
  const rows = [];
  for (const source of sources) {
    const result = await query(
      `SELECT * FROM flow_results(client_id=${vqlString(clientId)}, flow_id=${vqlString(flowId)}, artifact=${vqlString(artifact)}, source=${vqlString(source)}) LIMIT ${perSource}`,
    );
    rows.push(...result);
  }
  return rows.slice(0, Number(limit));
}

async function waitForFlow(clientId, flowId, waitMs) {
  const deadline = Date.now() + Math.max(0, Math.min(waitMs, 30000));
  let flow = null;
  do {
    const flows = await listFlows(clientId);
    flow = flows.find((f) => f.flowId === flowId) || null;
    if (flow && ['FINISHED', 'ERROR', 'UNKNOWN'].includes(flow.state)) return flow;
    if (Date.now() >= deadline) return flow;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  } while (Date.now() < deadline);
  return flow;
}

// Collections are recorded when the flow is created. The stored state can go
// stale when the caller did not wait for completion, so before answering
// collection queries we reconcile any non-terminal state against the live
// Velociraptor flow list. Nothing is inferred: the state is only changed to
// the state Velociraptor itself reports.
async function refreshCollectionStates(items) {
  const pending = items.filter((c) => c && c.flowId && c.clientId && !['FINISHED', 'ERROR', 'UNKNOWN'].includes(String(c.state || '').toUpperCase()));
  if (pending.length === 0) return items;
  const byClient = new Map();
  for (const collection of pending) {
    const list = byClient.get(collection.clientId) || [];
    list.push(collection);
    byClient.set(collection.clientId, list);
  }
  let changed = false;
  for (const [clientId, list] of byClient) {
    if (!CLIENT_ID_RE.test(clientId)) continue;
    let flows;
    try {
      flows = await listFlows(clientId);
    } catch (error) {
      log('warn', 'collection state refresh failed; keeping stored state', { clientId, error: error.message });
      continue;
    }
    for (const collection of list) {
      const flow = flows.find((f) => f.flowId === collection.flowId);
      if (flow && flow.state && flow.state !== collection.state) {
        collection.state = flow.state;
        collection.updatedAt = new Date().toISOString();
        if (flow.totalCollectedRows != null) collection.totalCollectedRows = flow.totalCollectedRows;
        changed = true;
      }
    }
  }
  if (changed) saveCollections(items);
  return items;
}

function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function send(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}

function authorized(req) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return false;
  const provided = header.slice(7);
  const expected = TOKEN;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://dfir.local');
  if (req.method === 'GET' && url.pathname === '/healthz') {
    let ok = false;
    let detail = '';
    try {
      await query('SELECT 1 AS ok FROM scope()', 8000);
      ok = true;
    } catch (error) {
      detail = error.message;
    }
    send(res, ok ? 200 : 503, { status: ok ? 'ok' : 'degraded', velociraptor: ok, detail });
    return;
  }
  if (!authorized(req)) {
    send(res, 401, { error: 'unauthorized' });
    return;
  }

  try {
    if (req.method === 'GET' && url.pathname === '/clients') {
      send(res, 200, { clients: await listClients() });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/artifacts') {
      send(res, 200, {
        artifacts: Object.entries(ARTIFACTS).map(([name, meta]) => ({ name, ...meta })),
      });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/flows') {
      const clientId = url.searchParams.get('clientId') || '';
      if (!CLIENT_ID_RE.test(clientId)) {
        send(res, 400, { error: 'invalid clientId' });
        return;
      }
      send(res, 200, { flows: await listFlows(clientId) });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/collections') {
      const items = await refreshCollectionStates(loadCollections());
      const clientId = url.searchParams.get('clientId');
      const filtered = clientId ? items.filter((c) => c.clientId === clientId) : items;
      send(res, 200, { collections: filtered });
      return;
    }

    const resultsMatch = url.pathname.match(/^\/collections\/([a-f0-9]{8,32})\/results$/);
    if (req.method === 'GET' && resultsMatch) {
      const items = await refreshCollectionStates(loadCollections());
      const collection = items.find((c) => c.id === resultsMatch[1]);
      if (!collection) {
        send(res, 404, { error: 'collection not found' });
        return;
      }
      const limit = Math.min(Math.max(Number(url.searchParams.get('limit') || 500), 1), 2000);
      const rows = await fetchResults(collection.clientId, collection.flowId, collection.artifact, limit);
      send(res, 200, { collection, rows, rowCount: rows.length });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/collect') {
      const raw = await readBody(req);
      let body;
      try {
        body = JSON.parse(raw || '{}');
      } catch {
        send(res, 400, { error: 'invalid JSON body' });
        return;
      }
      const { clientId, artifact } = body;
      const waitMs = Number(body.waitMs || 0);
      if (!CLIENT_ID_RE.test(String(clientId || ''))) {
        send(res, 400, { error: 'invalid clientId' });
        return;
      }
      if (!Object.prototype.hasOwnProperty.call(ARTIFACTS, artifact)) {
        send(res, 400, { error: 'artifact is not in the DFIR allow-list' });
        return;
      }
      const rows = await query(
        `SELECT collect_client(client_id=${vqlString(clientId)}, artifacts=${vqlString(artifact)}) AS flow FROM scope()`,
      );
      const flowId = rows?.[0]?.flow?.flow_id;
      if (!flowId || !FLOW_ID_RE.test(flowId)) {
        send(res, 502, { error: 'Velociraptor did not return a flow id', raw: rows?.[0] || null });
        return;
      }
      const collection = {
        id: crypto.randomBytes(8).toString('hex'),
        clientId,
        artifact,
        flowId,
        state: 'RUNNING',
        createdAt: new Date().toISOString(),
        requestedBy: String(body.requestedBy || 'babushka').slice(0, 80),
        reason: String(body.reason || '').slice(0, 300),
      };
      let results = null;
      if (waitMs > 0) {
        const flow = await waitForFlow(clientId, flowId, waitMs);
        collection.state = flow?.state || 'UNKNOWN';
        if (flow?.state === 'FINISHED') {
          results = await fetchResults(clientId, flowId, artifact, 500);
        }
      }
      const items = loadCollections();
      items.unshift(collection);
      saveCollections(items);
      send(res, 201, { collection, results, rowCount: results ? results.length : 0 });
      return;
    }

    send(res, 404, { error: 'not found' });
  } catch (error) {
    log('error', 'request failed', { path: url.pathname, error: error.message });
    send(res, 502, { error: error.message || 'dfir backend error' });
  }
});

server.listen(PORT, '0.0.0.0', () => {
  log('info', 'dfir wrapper started', { port: PORT, apiConfig: API_CONFIG, artifacts: Object.keys(ARTIFACTS).length });
});
