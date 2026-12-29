#!/usr/bin/env node
// Point Babushka's persisted integration settings at the TLS edge gateway and
// re-run every integration health check. Uses the public admin API over HTTPS
// (so each change is audited by Babushka itself) and verifies the gateway
// certificate against the lab Root CA.
//
// Usage:
//   node scripts/tls/apply-tls-integrations.mjs
//   BK_BASE=https://127.0.0.1:8612 node scripts/tls/apply-tls-integrations.mjs
//
// Credentials default to BABUSHKA_BOOTSTRAP_ADMIN_EMAIL / _PASSWORD read from
// the repository .env (or BK_EMAIL / BK_PASSWORD environment variables).

import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../..');
const caFile = process.env.BK_CA || path.join(repoRoot, 'gateway/certs/root-ca.crt');
const base = (process.env.BK_BASE || 'https://localhost:8612').replace(/\/$/, '');

function readDotEnv() {
  const values = {};
  const envPath = path.join(repoRoot, '.env');
  if (!fs.existsSync(envPath)) return values;
  for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const match = line.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (match) values[match[1]] = match[2].trim();
  }
  return values;
}

const dotenv = readDotEnv();
const email = process.env.BK_EMAIL || dotenv.BABUSHKA_BOOTSTRAP_ADMIN_EMAIL || 'admin@babushka.local';
const password = process.env.BK_PASSWORD || dotenv.BABUSHKA_BOOTSTRAP_ADMIN_PASSWORD;
if (!password) throw new Error('Set BK_PASSWORD or BABUSHKA_BOOTSTRAP_ADMIN_PASSWORD in .env');
const ca = fs.readFileSync(caFile);

function request(method, urlPath, { body, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(base + urlPath);
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    const req = https.request(
      {
        hostname: url.hostname,
        port: url.port || 443,
        path: `${url.pathname}${url.search}`,
        method,
        ca,
        family: 4,
        headers: {
          accept: 'application/json',
          ...(payload ? { 'content-type': 'application/json', 'content-length': payload.length } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = text;
          try {
            json = JSON.parse(text);
          } catch {
            /* keep text */
          }
          resolve({ status: res.statusCode, headers: res.headers, json, text });
        });
      },
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

const login = await request('POST', '/api/v1/auth/login', { body: { email, password } });
if (login.status !== 200) throw new Error(`Login failed (${login.status}): ${login.text.slice(0, 300)}`);
const cookies = login.headers['set-cookie'] || [];
const jar = {};
for (const raw of cookies) {
  const [pair] = raw.split(';');
  const index = pair.indexOf('=');
  jar[pair.slice(0, index)] = pair.slice(index + 1);
}
const csrf = jar.babushka_csrf;
if (!csrf) throw new Error('Login did not return babushka_csrf cookie');
const sessionHeaders = {
  cookie: Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; '),
  'x-babushka-csrf': csrf,
};

const shuffleWebhookUrl = dotenv.SHUFFLE_WEBHOOK_URL || process.env.SHUFFLE_WEBHOOK_URL || '';
const tracecatAlertWebhookUrl =
  dotenv.TRACECAT_ALERT_WEBHOOK_URL || process.env.TRACECAT_ALERT_WEBHOOK_URL || '';

const updates = {
  wazuh: {
    url: 'https://tls-gateway:5500',
    indexerUrl: 'https://tls-gateway:9200',
    verifyTls: true,
  },
  thehive: { url: 'https://tls-gateway:9000', verifyTls: true },
  cortex: { url: 'https://tls-gateway:9001', verifyTls: true },
  shuffle: {
    url: 'https://tls-gateway:5001',
    ...(shuffleWebhookUrl ? { webhookUrl: shuffleWebhookUrl } : {}),
    verifyTls: true,
  },
  dfir: { url: 'https://tls-gateway:9010', verifyTls: true },
  tracecat: {
    url: 'https://tls-gateway:8510',
    ...(tracecatAlertWebhookUrl ? { alertWebhookUrl: tracecatAlertWebhookUrl } : {}),
    verifyTls: true,
  },
  taxii: {
    url: 'https://tls-gateway:8620',
    apiRoot: 'https://tls-gateway:8620/api/v1',
    verifyTls: true,
  },
  dolphin: { baseUrl: 'https://tls-gateway:11434' },
};

const current = await request('GET', '/api/v1/integrations', { headers: sessionHeaders });
if (current.status !== 200) throw new Error(`GET integrations failed (${current.status}): ${current.text.slice(0, 300)}`);
const items = Array.isArray(current.json) ? current.json : current.json.items || current.json.integrations || [];
const byKey = new Map(items.map((item) => [item.key, item]));

let changed = 0;
for (const [key, settings] of Object.entries(updates)) {
  const existing = byKey.get(key);
  const target = {};
  for (const [field, value] of Object.entries(settings)) {
    if (existing?.settings?.[field] !== value) target[field] = value;
  }
  if (Object.keys(target).length === 0) {
    console.log(`[tls] ${key}: already up to date`);
    continue;
  }
  const res = await request('PUT', `/api/v1/integrations/${key}`, {
    headers: sessionHeaders,
    body: { settings: target },
  });
  if (res.status !== 200) throw new Error(`PUT ${key} failed (${res.status}): ${res.text.slice(0, 300)}`);
  changed += 1;
  console.log(`[tls] ${key}: updated ${Object.keys(target).join(', ')}`);
}

const tested = await request('POST', '/api/v1/integrations/test-all', { headers: sessionHeaders, body: {} });
if (tested.status !== 200) throw new Error(`test-all failed (${tested.status}): ${tested.text.slice(0, 400)}`);
const results = tested.json.results || [];
console.log(`[tls] integration settings changed: ${changed}; health checks: ${tested.json.connected}/${tested.json.total} connected`);
for (const result of results) {
  console.log(`  - ${result.key}: ${result.state}${result.message ? ` (${result.message})` : ''}`);
}
const unhealthy = results.filter((r) => !['connected', 'configured', 'disabled', 'configuration_incomplete'].includes(r.state));
if (unhealthy.length > 0) {
  console.error(`[tls] unhealthy integrations: ${unhealthy.map((r) => `${r.key}=${r.state}`).join(', ')}`);
  process.exit(1);
}
