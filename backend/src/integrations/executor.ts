import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { Client, type ConnectConfig } from 'ssh2';
import { config } from '../config';
import { logger } from '../core/logger';

type Ctx = { settings: Record<string, unknown>; secrets: Record<string, string> };

export interface ExecutionRequest {
  host: string;
  script: string;
  language: 'bash' | 'powershell' | 'ansible' | 'config';
  timeoutSeconds: number;
}

export interface ExecutionResult {
  status: 'succeeded' | 'failed' | 'timed_out' | 'blocked';
  adapter: string;
  exitCode?: number;
  stdout: string;
  stderr: string;
  error?: string;
  durationMs: number;
  targetHost: string;
}

export interface CommandResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
}

export interface RemoteExecutor {
  readonly name: string;
  isConfigured(): boolean;
  execute(request: ExecutionRequest): Promise<ExecutionResult>;
  runFixedCommand(host: string, command: string, timeoutSeconds: number): Promise<CommandResult>;
}

function s(settings: Record<string, unknown>, key: string, fallback = ''): string {
  const value = settings[key];
  return typeof value === 'string' ? value : fallback;
}

function b(settings: Record<string, unknown>, key: string, fallback: boolean): boolean {
  const value = settings[key];
  return typeof value === 'boolean' ? value : fallback;
}

function n(settings: Record<string, unknown>, key: string, fallback: number): number {
  const value = settings[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function cap(value: string, max = 65536): string {
  return value.length <= max ? value : `${value.slice(0, max)}\n…[output truncated]`;
}

function fingerprint(key: Buffer): string {
  const digest = crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
  return `SHA256:${digest}`;
}

/**
 * Parses the host-key allowlist. Entries are either "host=SHA256:..." or a bare
 * fingerprint applied to every target. Host-key verification is mandatory unless
 * explicitly disabled in configuration.
 */
export function parseHostKeyAllowlist(raw: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const entry of raw.split(',').map((value) => value.trim()).filter(Boolean)) {
    const eq = entry.indexOf('=');
    if (eq > 0) {
      const host = entry.slice(0, eq).trim().toLowerCase();
      const value = entry.slice(eq + 1).trim();
      map.set(host, [...(map.get(host) ?? []), value]);
    } else {
      map.set('*', [...(map.get('*') ?? []), entry]);
    }
  }
  return map;
}

function hostKeyMatches(allowlist: Map<string, string[]>, host: string, key: Buffer): boolean {
  const actual = fingerprint(key);
  const entries = [...(allowlist.get('*') ?? []), ...(allowlist.get(host.toLowerCase()) ?? [])];
  return entries.some((entry) => entry === actual || entry.replace(/^SHA256:/i, '') === actual.replace(/^SHA256:/i, ''));
}

export class SshExecutor implements RemoteExecutor {
  readonly name = 'ssh';
  private readonly user: string;
  private readonly port: number;
  private readonly privateKeyPath: string;
  private readonly password: string;
  private readonly hostKeys: Map<string, string[]>;
  private readonly useSudo: boolean;
  private readonly verifyHostKey: boolean;

  constructor(ctx: Ctx) {
    this.user = s(ctx.settings, 'sshUser', config.env.executor.sshUser);
    this.port = n(ctx.settings, 'sshPort', config.env.executor.sshPort);
    this.privateKeyPath = s(ctx.settings, 'sshPrivateKeyPath', config.env.executor.sshPrivateKeyPath);
    this.password = ctx.secrets.sshPassword || config.env.executor.sshPassword;
    this.hostKeys = parseHostKeyAllowlist(
      s(ctx.settings, 'sshHostKeySha256', config.env.executor.sshHostKeySha256),
    );
    this.useSudo = b(ctx.settings, 'useSudo', true);
    this.verifyHostKey = b(ctx.settings, 'verifyHostKey', true) && config.remediation.requireHostKeyVerification;
  }

  isConfigured(): boolean {
    return Boolean(this.user && (this.privateKeyPath || this.password));
  }

  private connectConfig(host: string): ConnectConfig {
    if (this.verifyHostKey && this.hostKeys.size === 0) {
      throw new Error(
        'SSH host-key verification is enabled but no fingerprint is configured. Add host=SHA256:... to the executor configuration.',
      );
    }
    let privateKey: Buffer | undefined;
    if (this.privateKeyPath) {
      if (!fs.existsSync(this.privateKeyPath)) {
        throw new Error(`SSH private key not found: ${this.privateKeyPath}`);
      }
      privateKey = fs.readFileSync(this.privateKeyPath);
    }
    if (!privateKey && !this.password) throw new Error('No SSH private key or password configured');
    return {
      host,
      port: this.port,
      username: this.user,
      ...(privateKey ? { privateKey } : { password: this.password }),
      readyTimeout: 15000,
      keepaliveInterval: 5000,
      keepaliveCountMax: 3,
      hostVerifier: (key: Buffer) => {
        if (!this.verifyHostKey) return true;
        const ok = hostKeyMatches(this.hostKeys, host, key);
        if (!ok) logger.warn({ host }, 'ssh host key rejected');
        return ok;
      },
    };
  }

  async execute(request: ExecutionRequest): Promise<ExecutionResult> {
    if (request.language !== 'bash') {
      return {
        status: 'blocked',
        adapter: this.name,
        stdout: '',
        stderr: '',
        error: `SSH adapter only executes bash scripts; received ${request.language}`,
        durationMs: 0,
        targetHost: request.host,
      };
    }
    return this.runScript(request.host, request.script, request.timeoutSeconds, this.useSudo ? 'sudo -n bash -s' : 'bash -s');
  }

  private runScript(host: string, script: string, timeoutSeconds: number, command: string): Promise<ExecutionResult> {
    const started = Date.now();
    return new Promise<ExecutionResult>((resolve) => {
      let stdout = '';
      let stderr = '';
      let settled = false;
      let client: Client;
      try {
        client = new Client();
      } catch (err) {
        resolve({
          status: 'blocked',
          adapter: this.name,
          stdout: '',
          stderr: '',
          error: (err as Error).message,
          durationMs: 0,
          targetHost: host,
        });
        return;
      }
      const finish = (result: Omit<ExecutionResult, 'durationMs' | 'targetHost' | 'adapter'>) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          client.end();
        } catch {
          /* ignore */
        }
        resolve({ ...result, adapter: this.name, durationMs: Date.now() - started, targetHost: host });
      };
      const timer = setTimeout(() => {
        finish({
          status: 'timed_out',
          stdout: cap(stdout),
          stderr: cap(stderr),
          error: `Execution exceeded ${timeoutSeconds}s timeout`,
        });
        try {
          client.destroy();
        } catch {
          /* ignore */
        }
      }, Math.max(5, timeoutSeconds) * 1000);

      try {
        client
          .on('ready', () => {
            client.exec(command, { pty: false }, (err, stream) => {
              if (err) {
                finish({ status: 'failed', stdout: cap(stdout), stderr: cap(stderr), error: err.message });
                return;
              }
              stream.on('data', (data: Buffer) => {
                stdout += data.toString('utf8');
              });
              stream.stderr.on('data', (data: Buffer) => {
                stderr += data.toString('utf8');
              });
              stream.on('close', (code: number | null) => {
                const exitCode = typeof code === 'number' ? code : undefined;
                finish({
                  status: exitCode === 0 ? 'succeeded' : 'failed',
                  exitCode,
                  stdout: cap(stdout),
                  stderr: cap(stderr),
                  ...(exitCode !== 0 ? { error: `Remote command exited with code ${String(exitCode)}` } : {}),
                });
              });
              stream.end(script);
            });
          })
          .on('error', (err) => {
            finish({ status: 'failed', stdout: cap(stdout), stderr: cap(stderr), error: err.message });
          })
          .connect(this.connectConfig(host));
      } catch (err) {
        finish({ status: 'blocked', stdout: '', stderr: '', error: (err as Error).message });
      }
    });
  }

  async runFixedCommand(host: string, command: string, timeoutSeconds: number): Promise<CommandResult> {
    const result = await this.runScript(host, `#!/bin/bash\n${command}\n`, timeoutSeconds, this.useSudo ? 'sudo -n bash -s' : 'bash -s');
    return {
      exitCode: result.exitCode ?? null,
      stdout: result.stdout,
      stderr: result.stderr,
      timedOut: result.status === 'timed_out',
      durationMs: result.durationMs,
    };
  }
}

function execFileAsync(file: string, args: string[], timeoutMs: number): Promise<CommandResult> {
  const started = Date.now();
  return new Promise((resolve) => {
    execFile(file, args, { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024, windowsHide: true }, (error, stdout, stderr) => {
      const err = error as (Error & { code?: number | string; killed?: boolean }) | null;
      resolve({
        exitCode: typeof err?.code === 'number' ? err.code : error ? null : 0,
        stdout: cap(stdout ?? ''),
        stderr: cap(stderr ?? ''),
        timedOut: Boolean(err?.killed),
        durationMs: Date.now() - started,
      });
    });
  });
}

export class AnsibleExecutor implements RemoteExecutor {
  readonly name = 'ansible';
  private readonly binary: string;
  private readonly privateKeyPath: string;
  private readonly remoteUser: string;
  private readonly checkHostKeys: boolean;

  constructor(ctx: Ctx) {
    this.binary = s(ctx.settings, 'ansibleBin', config.env.executor.ansiblePlaybookBin);
    this.privateKeyPath = s(ctx.settings, 'sshPrivateKeyPath', config.env.executor.sshPrivateKeyPath);
    this.remoteUser = s(ctx.settings, 'sshUser', config.env.executor.sshUser);
    this.checkHostKeys = config.remediation.requireHostKeyVerification;
  }

  isConfigured(): boolean {
    return Boolean(this.remoteUser);
  }

  async execute(request: ExecutionRequest): Promise<ExecutionResult> {
    if (request.language !== 'bash' && request.language !== 'ansible') {
      return {
        status: 'blocked',
        adapter: this.name,
        stdout: '',
        stderr: '',
        error: `Ansible adapter cannot execute ${request.language}`,
        durationMs: 0,
        targetHost: request.host,
      };
    }
    const started = Date.now();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'babushka-'));
    const scriptPath = path.join(dir, 'remediation.sh');
    fs.writeFileSync(scriptPath, request.script, { mode: 0o700 });
    const args = [
      'all',
      '-i',
      `${request.host},`,
      '-m',
      'script',
      '-a',
      scriptPath,
      '-u',
      this.remoteUser,
      ...(this.privateKeyPath ? ['--private-key', this.privateKeyPath] : []),
    ];
    try {
      const result = await new Promise<CommandResult>((resolve) => {
        execFile(
          this.binary,
          args,
          {
            timeout: Math.max(5, request.timeoutSeconds) * 1000,
            maxBuffer: 8 * 1024 * 1024,
            env: {
              ...process.env,
              ANSIBLE_HOST_KEY_CHECKING: this.checkHostKeys ? 'True' : 'False',
              ANSIBLE_NOCOLOR: '1',
            },
          },
          (error, stdout, stderr) => {
            const err = error as (Error & { code?: number | string; killed?: boolean }) | null;
            resolve({
              exitCode: typeof err?.code === 'number' ? err.code : error ? null : 0,
              stdout: cap(stdout ?? ''),
              stderr: cap(stderr ?? ''),
              timedOut: Boolean(err?.killed),
              durationMs: Date.now() - started,
            });
          },
        );
      });
      return {
        status: result.timedOut ? 'timed_out' : result.exitCode === 0 ? 'succeeded' : 'failed',
        adapter: this.name,
        exitCode: result.exitCode ?? undefined,
        stdout: result.stdout,
        stderr: result.stderr,
        error: result.timedOut ? 'Ansible execution timed out' : result.exitCode === 0 ? undefined : 'Ansible returned a non-zero exit code',
        durationMs: Date.now() - started,
        targetHost: request.host,
      };
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  async runFixedCommand(host: string, command: string, timeoutSeconds: number): Promise<CommandResult> {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'babushka-cmd-'));
    const scriptPath = path.join(dir, 'command.sh');
    fs.writeFileSync(scriptPath, `#!/bin/bash\nset -euo pipefail\n${command}\n`, { mode: 0o700 });
    try {
      return await new Promise<CommandResult>((resolve) => {
        execFile(
          this.binary,
          ['all', '-i', `${host},`, '-m', 'script', '-a', scriptPath, '-u', this.remoteUser, ...(this.privateKeyPath ? ['--private-key', this.privateKeyPath] : [])],
          {
            timeout: Math.max(5, timeoutSeconds) * 1000,
            maxBuffer: 8 * 1024 * 1024,
            env: { ...process.env, ANSIBLE_HOST_KEY_CHECKING: this.checkHostKeys ? 'True' : 'False', ANSIBLE_NOCOLOR: '1' },
          },
          (error, stdout, stderr) => {
            const err = error as (Error & { code?: number | string; killed?: boolean }) | null;
            resolve({
              exitCode: typeof err?.code === 'number' ? err.code : error ? null : 0,
              stdout: cap(stdout ?? ''),
              stderr: cap(stderr ?? ''),
              timedOut: Boolean(err?.killed),
              durationMs: 0,
            });
          },
        );
      });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
}

export class DisabledExecutor implements RemoteExecutor {
  readonly name = 'disabled';
  isConfigured(): boolean {
    return false;
  }
  async execute(request: ExecutionRequest): Promise<ExecutionResult> {
    return {
      status: 'blocked',
      adapter: 'disabled',
      stdout: '',
      stderr: '',
      error: 'No execution adapter is configured. Remediation execution is disabled.',
      durationMs: 0,
      targetHost: request.host,
    };
  }
  async runFixedCommand(): Promise<CommandResult> {
    throw new Error('No remote execution adapter is configured');
  }
}

export function createExecutor(ctx: Ctx): RemoteExecutor {
  const adapter = s(ctx.settings, 'adapter', config.env.executor.adapter);
  if (adapter === 'ssh') return new SshExecutor(ctx);
  if (adapter === 'ansible') return new AnsibleExecutor(ctx);
  return new DisabledExecutor();
}

export { execFileAsync };
