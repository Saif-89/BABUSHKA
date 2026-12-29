// Tails Suricata's eve.json and forwards alert events to Babushka's signed
// ingestion webhook. No buffering to disk: offsets are in memory and a
// restart simply re-reads the file; Babushka's signature ledger rejects
// byte-identical replays with 409, which the forwarder treats as delivered.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';

const EVE_PATH = process.env.EVE_PATH || '/var/log/suricata/eve.json';
const INGEST_URL = process.env.BABUSHKA_INGEST_URL || 'http://babushka-api:8080/api/v1/ingest/suricata';
const SECRET = process.env.BABUSHKA_INGEST_SECRET || '';
const PORT = Number(process.env.HEALTH_PORT || 9020);
const POLL_MS = Number(process.env.POLL_MS || 500);
// Suricata logs every flow/DNS/HTTP event to eve.json, not only alerts. After a
// restart the forwarder re-reads from offset 0, and a single `Buffer.alloc(size)`
// of a multi-megabyte file (or a burst after Suricata was down) would exceed the
// container memory limit and get OOM-killed before it ever reaches the end.
// Read a bounded window per poll instead so memory stays flat while catching up.
const MAX_CHUNK_BYTES = Number(process.env.MAX_CHUNK_BYTES || 512 * 1024);
const MAX_PARTIAL_BYTES = 1024 * 1024;

if (!SECRET) {
  console.error('BABUSHKA_INGEST_SECRET is required; refusing to start without signing capability');
  process.exit(1);
}

let offset = 0;
let partial = Buffer.alloc(0);
let inode = null;
const counters = { alertsSeen: 0, forwarded: 0, accepted: 0, duplicates: 0, failed: 0, lastAlertAt: null, lastError: null };

function log(level, message, extra = {}) {
  console.log(JSON.stringify({ ts: new Date().toISOString(), level, message, ...extra }));
}

async function forward(rawLine) {
  const timestamp = new Date().toISOString();
  const signature = crypto.createHmac('sha256', SECRET).update(`${timestamp}.`).update(rawLine).digest('hex');
  const idempotencyKey = crypto.createHash('sha256').update(rawLine).digest('hex');
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      const response = await fetch(INGEST_URL, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-babushka-signature': `sha256=${signature}`,
          'x-babushka-timestamp': timestamp,
          'x-babushka-idempotency-key': idempotencyKey,
          'user-agent': 'Babushka-Suricata-Forwarder/1.0',
        },
        body: rawLine,
        signal: AbortSignal.timeout(10000),
      });
      if (response.status === 202) {
        counters.accepted += 1;
        return true;
      }
      if (response.status === 409 || response.status === 200) {
        counters.duplicates += 1;
        return true;
      }
      const text = (await response.text().catch(() => '')).slice(0, 300);
      counters.lastError = `HTTP ${response.status}: ${text}`;
      if (response.status >= 400 && response.status < 500) {
        log('warn', 'ingest rejected alert', { status: response.status, body: text });
        return false;
      }
    } catch (error) {
      counters.lastError = error.message;
    }
    if (attempt < 3) await new Promise((resolve) => setTimeout(resolve, 750 * attempt));
  }
  counters.failed += 1;
  log('error', 'failed to forward alert after retries', { error: counters.lastError });
  return false;
}

function handleLine(line) {
  const text = line.toString('utf8').trim();
  if (!text) return;
  let event;
  try {
    event = JSON.parse(text);
  } catch {
    return;
  }
  if (event.event_type !== 'alert' || !event.alert) return;
  counters.alertsSeen += 1;
  counters.lastAlertAt = new Date().toISOString();
  // Normalize the line so every forwarded body is valid compact JSON.
  const body = JSON.stringify(event);
  forward(body).then((ok) => {
    if (ok) counters.forwarded += 1;
    log(ok ? 'info' : 'warn', 'suricata alert forwarded', {
      signature: event.alert?.signature,
      signatureId: event.alert?.signature_id,
      srcIp: event.src_ip,
      destIp: event.dest_ip,
      ok,
    });
  });
}

function poll() {
  try {
    let stat;
    try {
      stat = fs.statSync(EVE_PATH);
    } catch {
      return;
    }
    if (inode !== null && (stat.ino !== inode || stat.size < offset)) {
      log('info', 'eve.json rotated or truncated; resetting offset', { previousOffset: offset });
      offset = 0;
      partial = Buffer.alloc(0);
    }
    inode = stat.ino;
    if (stat.size <= offset) return;
    const length = Math.min(stat.size - offset, MAX_CHUNK_BYTES);
    const fd = fs.openSync(EVE_PATH, 'r');
    const chunk = Buffer.alloc(length);
    try {
      fs.readSync(fd, chunk, 0, length, offset);
    } finally {
      fs.closeSync(fd);
    }
    offset += length;
    const data = partial.length > 0 ? Buffer.concat([partial, chunk]) : chunk;
    const lastNewline = data.lastIndexOf(0x0a);
    if (lastNewline < 0) {
      // A single line larger than our read window: keep buffering, but never
      // let an unterminated line grow without bound.
      partial = data.length > MAX_PARTIAL_BYTES ? Buffer.alloc(0) : data;
      return;
    }
    const complete = data.subarray(0, lastNewline + 1);
    partial = data.subarray(lastNewline + 1);
    for (const line of complete.toString('utf8').split('\n')) handleLine(Buffer.from(line, 'utf8'));
  } catch (error) {
    counters.lastError = error.message;
    log('warn', 'poll error', { error: error.message });
  }
}

setInterval(poll, POLL_MS);

http
  .createServer((req, res) => {
    if (req.url === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', evePath: EVE_PATH, offset, ...counters }));
      return;
    }
    res.writeHead(404).end();
  })
  .listen(PORT, '0.0.0.0', () => log('info', 'suricata forwarder started', { ingestUrl: INGEST_URL, evePath: EVE_PATH, port: PORT }));
