#!/usr/bin/env node
// Live verification of the BABUSHKA SOC Lab TLS edge.
//
// Checks every host-exposed endpoint against the repository Root CA:
//   - certificate chain validates for "localhost" (SAN match)
//   - negotiated protocol is TLS 1.2+ (expected TLS 1.3)
//   - HSTS header is present
//   - plain HTTP on the same port is rejected (400 from Caddy)
//   - certificate expiry / chain metadata for the private PKI
//
// Usage:
//   node scripts/tls/verify-tls.mjs
//   node scripts/tls/verify-tls.mjs --host 127.0.0.1
//   node scripts/tls/verify-tls.mjs --root path\\to\\root-ca.crt

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../..');
const args = process.argv.slice(2);
function argValue(name, fallback) {
  const index = args.indexOf(name);
  return index >= 0 && args[index + 1] ? args[index + 1] : fallback;
}
const host = argValue('--host', 'localhost');
const rootCaPath = argValue('--root', path.join(repoRoot, 'gateway/certs/root-ca.crt'));

const endpoints = [
  { port: 8610, name: 'Babushka web', path: '/health', expect: [200] },
  { port: 8612, name: 'Babushka API', path: '/health', expect: [200] },
  { port: 8453, name: 'Wazuh dashboard', path: '/', expect: [200, 302] },
  { port: 9000, name: 'TheHive', path: '/', expect: [200, 301, 302, 303, 307, 308] },
  { port: 9001, name: 'Cortex', path: '/', expect: [200, 301, 302, 303, 307, 308] },
  { port: 3001, name: 'Shuffle UI', path: '/', expect: [200] },
  { port: 5001, name: 'Shuffle API', path: '/api/v1/health', expect: [200] },
  { port: 8510, name: 'Tracecat', path: '/api/health', expect: [200] },
  { port: 8620, name: 'TAXII', path: '/', expect: [401] },
  { port: 8889, name: 'Velociraptor GUI', path: '/', expect: [307, 302, 401] },
];

const ca = fs.readFileSync(rootCaPath);

function probeHttps(endpoint) {
  return new Promise((resolve) => {
    const req = https.request(
      {
        host,
        port: endpoint.port,
        path: endpoint.path,
        method: 'GET',
        ca,
        timeout: 10000,
        headers: { accept: '*/*' },
      },
      (res) => {
        let tls = null;
        let cert = null;
        let cipher = null;
        try {
          tls = res.socket.getProtocol();
          cert = res.socket.getPeerCertificate();
          cipher = res.socket.getCipher()?.name;
        } catch {
          /* connection closed */
        }
        const authorized = Boolean(res.socket.authorized);
        const authorizationError = res.socket.authorizationError || null;
        res.resume();
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            tls,
            cipher,
            authorized,
            authorizationError,
            cert,
          }),
        );
      },
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (error) => resolve({ error: error.message }));
    req.end();
  });
}

function probeHttp(endpoint) {
  return new Promise((resolve) => {
    const req = http.request(
      { host, port: endpoint.port, path: '/', method: 'GET', timeout: 4000 },
      (res) => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode }));
      },
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (error) => resolve({ error: error.message }));
    req.end();
  });
}

function parseCerts(file) {
  return [...fs.readFileSync(file, 'utf8').matchAll(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)].map(
    (match) => new crypto.X509Certificate(match[0]),
  );
}

const failures = [];
const pkiDir = path.dirname(path.resolve(rootCaPath));
const root = parseCerts(rootCaPath)[0];
const now = Date.now();
console.log(`PKI root: ${root.subject.replace(/\n/g, ', ')}`);
console.log(`  valid until: ${new Date(root.validTo).toISOString()}`);
if (!root.ca) failures.push('root CA certificate is not a CA');
if (Date.parse(root.validTo) <= now) failures.push('root CA certificate is expired');

const intermediatePath = path.join(pkiDir, 'intermediate-ca.crt');
const leaves = ['babushka', 'wazuh', 'thehive', 'cortex', 'shuffle', 'tracecat', 'taxii', 'velociraptor', 'ollama', 'dfir'];
if (fs.existsSync(intermediatePath)) {
  const intermediate = parseCerts(intermediatePath)[0];
  console.log(`Intermediate CA: ${intermediate.subject.replace(/\n/g, ', ')}`);
  if (!intermediate.ca) failures.push('intermediate certificate is not a CA');
  if (!intermediate.verify(root.publicKey)) failures.push('intermediate is not signed by the root CA');
  if (Date.parse(intermediate.validTo) <= now) failures.push('intermediate certificate is expired');
  for (const name of leaves) {
    const leafPath = path.join(pkiDir, `${name}.crt`);
    if (!fs.existsSync(leafPath)) {
      failures.push(`missing leaf certificate ${name}.crt`);
      continue;
    }
    const leaf = parseCerts(leafPath)[0];
    if (!leaf.verify(intermediate.publicKey)) failures.push(`${name}.crt is not signed by the intermediate CA`);
    if (Date.parse(leaf.validTo) <= now) failures.push(`${name}.crt is expired`);
    const days = (Date.parse(leaf.validTo) - Date.parse(leaf.validFrom)) / 86400000;
    if (days > 398) failures.push(`${name}.crt lifetime ${days.toFixed(0)}d exceeds 398d`);
    const san = leaf.subjectAltName || '';
    for (const required of ['DNS:localhost', 'DNS:tls-gateway', 'IP Address:127.0.0.1', 'IP Address:0:0:0:0:0:0:0:1']) {
      if (!san.includes(required)) failures.push(`${name}.crt SAN missing ${required}`);
    }
  }
} else {
  failures.push(`missing ${intermediatePath}`);
}

console.log('\nHost-exposed TLS endpoints:');
for (const endpoint of endpoints) {
  const result = await probeHttps(endpoint);
  const plain = await probeHttp(endpoint);
  const label = `${endpoint.port} ${endpoint.name}`;
  if (result.error) {
    failures.push(`${label}: ${result.error}`);
    console.log(`  FAIL  ${label}: ${result.error}`);
    continue;
  }
  const statusOk = endpoint.expect.includes(result.status);
  const tlsOk = result.authorized && result.authorizationError === null && /TLSv1\.[23]/.test(result.tls || '');
  const hsts = Boolean(result.headers['strict-transport-security']);
  const plainRejected = plain.status === 400 || Boolean(plain.error);
  if (!statusOk) failures.push(`${label}: unexpected HTTP ${result.status} (wanted ${endpoint.expect.join('/')})`);
  if (!tlsOk) failures.push(`${label}: TLS verification failed (${result.tls}, ${result.authorizationError})`);
  if (!hsts) failures.push(`${label}: missing Strict-Transport-Security`);
  if (!plainRejected) failures.push(`${label}: plain HTTP was accepted (status ${plain.status ?? plain.error})`);
  const ok = statusOk && tlsOk && hsts && plainRejected;
  console.log(
    `  ${ok ? 'PASS' : 'FAIL'}  ${label}: TLS ${result.tls} ${result.cipher}, cert=${result.cert?.subject?.CN || '?'}, HTTP ${result.status}, HSTS=${hsts ? 'yes' : 'no'}, plain-HTTP=${plain.status ?? 'rejected'}`,
  );
}

if (failures.length > 0) {
  console.error(`\n${failures.length} TLS verification failure(s):`);
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(`\nAll ${endpoints.length} host endpoints verified against ${path.basename(rootCaPath)}.`);
