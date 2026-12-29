import { describe, expect, it } from 'vitest';
import {
  decryptSecret,
  encryptSecret,
  hashPassword,
  hashToken,
  hmacSha256,
  maskSecret,
  sha256Hex,
  timingSafeEqualString,
  verifyPassword,
} from '../core/crypto';

describe('secret encryption envelope', () => {
  it('round-trips a secret and binds it to its AAD', () => {
    const aad = 'wazuh:apiPassword';
    const ciphertext = encryptSecret('super-secret-value', aad);
    expect(ciphertext.startsWith('v1.')).toBe(true);
    expect(ciphertext).not.toContain('super-secret-value');
    expect(decryptSecret(ciphertext, aad)).toBe('super-secret-value');
  });

  it('rejects a ciphertext moved to another integration/field', () => {
    const ciphertext = encryptSecret('value', 'wazuh:apiPassword');
    expect(() => decryptSecret(ciphertext, 'thehive:apiKey')).toThrow();
  });

  it('rejects tampered ciphertext', () => {
    const ciphertext = encryptSecret('value', 'aad');
    const parts = ciphertext.split('.');
    const data = Buffer.from(parts[2] ?? '', 'base64');
    data[0] = (data[0] ?? 0) ^ 0xff;
    parts[2] = data.toString('base64');
    expect(() => decryptSecret(parts.join('.'), 'aad')).toThrow();
  });

  it('produces a fresh IV for every encryption', () => {
    expect(encryptSecret('same', 'aad')).not.toBe(encryptSecret('same', 'aad'));
  });
});

describe('password hashing', () => {
  it('verifies a correct password and rejects a wrong one', async () => {
    const hash = await hashPassword('Str0ng-Lab-Password!');
    expect(hash.startsWith('scrypt$')).toBe(true);
    await expect(verifyPassword('Str0ng-Lab-Password!', hash)).resolves.toBe(true);
    await expect(verifyPassword('wrong-password', hash)).resolves.toBe(false);
  });

  it('rejects malformed encodings rather than throwing', async () => {
    await expect(verifyPassword('x', 'not-a-hash')).resolves.toBe(false);
    await expect(verifyPassword('x', 'scrypt$a$b$c$d$e')).resolves.toBe(false);
  });
});

describe('hashing helpers', () => {
  it('computes stable HMAC and SHA-256 values', () => {
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(hmacSha256('key', 'payload')).toBe(hmacSha256('key', 'payload'));
    expect(hashToken('token')).toHaveLength(64);
  });

  it('compares strings without length side channels', () => {
    expect(timingSafeEqualString('abc', 'abc')).toBe(true);
    expect(timingSafeEqualString('abc', 'abd')).toBe(false);
    expect(timingSafeEqualString('abc', 'abcd')).toBe(false);
  });

  it('masks secrets for display', () => {
    expect(maskSecret('')).toBe('');
    expect(maskSecret('short')).toBe('********');
    expect(maskSecret('averylongsecretvalue')).toBe('ave…ue');
  });
});
