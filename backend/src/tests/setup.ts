// Must run before any module that imports src/config.ts.
process.env.NODE_ENV = 'test';
process.env.APP_ENCRYPTION_KEY = Buffer.from('babushka-test-key-32-bytes-long!!', 'utf8')
  .subarray(0, 32)
  .toString('base64');
process.env.MONGODB_URI = 'mongodb://127.0.0.1:27017/babushka-test';
process.env.BABUSHKA_SCHEDULER_ENABLED = 'false';
process.env.BABUSHKA_INGEST_REQUIRE_SIGNATURE = 'true';
process.env.BABUSHKA_REMEDIATION_ENABLED = 'false';
