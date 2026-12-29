import { spawn } from 'node:child_process';
import { config } from '../config';
import { sha256Hex } from '../core/crypto';
import { logger } from '../core/logger';

export interface ValidationCheck {
  id: string;
  name: string;
  severity: 'info' | 'warning' | 'blocking';
  passed: boolean;
  detail: string;
}

export interface ScriptValidationResult {
  status: 'passed' | 'failed' | 'unverifiable';
  passed: boolean;
  checks: ValidationCheck[];
  blockingIssues: string[];
  validatorVersion: string;
  scriptHash: string;
  durationMs: number;
}

export const VALIDATOR_VERSION = 'babushka-validator/1.0';

interface ForbiddenPattern {
  id: string;
  pattern: RegExp;
  message: string;
  severity: 'blocking' | 'warning';
}

/**
 * Destructive or non-auditable patterns are rejected before a script can ever
 * reach an execution adapter. This list is intentionally conservative: a
 * proposal that needs one of these operations must be rewritten by a human.
 */
const FORBIDDEN: ForbiddenPattern[] = [
  { id: 'fork_bomb', pattern: /:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:/, message: 'Fork bomb pattern', severity: 'blocking' },
  { id: 'recursive_root_delete', pattern: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\s+(\/(\s|$|\*)|~\/?\s*$|\$HOME\/?\s*$)/, message: 'Recursive delete of / or home directory', severity: 'blocking' },
  { id: 'filesystem_format', pattern: /\b(mkfs(\.\w+)?|mke2fs|wipefs)\b/, message: 'Filesystem formatting command', severity: 'blocking' },
  { id: 'raw_disk_write', pattern: /\bdd\b[^\n]*\bof=\/dev\/(sd|nvme|hd|vd)/, message: 'Raw block-device write', severity: 'blocking' },
  { id: 'redirect_block_device', pattern: />\s*\/dev\/(sd|nvme|hd|vd)/, message: 'Direct write to a block device', severity: 'blocking' },
  { id: 'world_writable_root', pattern: /\bchmod\s+(-R\s+)?777\s+\/(\s|$)/, message: 'World-writable root directory', severity: 'blocking' },
  { id: 'remote_code_pipe', pattern: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|k)?sh\b/, message: 'Remote code piped directly to a shell', severity: 'blocking' },
  { id: 'remote_code_eval', pattern: /\b(curl|wget)\b[^\n]*\b(-o|output-document)\b[^\n]*&&\s*(sudo\s+)?(ba)?sh\b/, message: 'Download-then-execute pattern', severity: 'blocking' },
  { id: 'encoded_execution', pattern: /\bbase64\s+(-d|--decode)\b[^\n]*\|\s*(ba)?sh\b/, message: 'Base64-decoded shell execution', severity: 'blocking' },
  { id: 'disable_agent', pattern: /\b(systemctl|service)\s+(stop|disable|mask)\s+wazuh-agent/, message: 'Disabling the Wazuh agent would blind monitoring', severity: 'blocking' },
  { id: 'disable_audit', pattern: /\b(systemctl|service)\s+(stop|disable|mask)\s+(auditd|rsyslog|systemd-journald)/, message: 'Disabling audit or logging services', severity: 'blocking' },
  { id: 'flush_firewall', pattern: /\b(iptables\s+-F|nft\s+flush\s+ruleset|ufw\s+disable)\b/, message: 'Flushing or disabling the firewall', severity: 'blocking' },
  { id: 'clear_logs', pattern: /\b(history\s+-c|shred\b[^\n]*\.log|truncate\s+-s\s*0\s+\/var\/log|>\s*\/var\/log\/)/, message: 'Clearing or truncating security logs', severity: 'blocking' },
  { id: 'reverse_shell', pattern: /\b(nc|ncat|netcat)\b[^\n]*\s-e\s|\/dev\/tcp\/[0-9.]+\/\d+/, message: 'Reverse shell pattern', severity: 'blocking' },
  { id: 'sudoers_direct_write', pattern: /(>>?|sed\s+-i|tee)\s*[^\n]*\/etc\/sudoers\b/, message: 'Direct edit of /etc/sudoers (use visudo policy)', severity: 'blocking' },
  { id: 'passwordless_account', pattern: /\b(passwd\s+-d|useradd\b[^\n]*-p\s*['"]{2})/, message: 'Creating or converting an account without a password', severity: 'blocking' },
  { id: 'credential_read', pattern: /\b(cat|cp|tar|scp|curl)\b[^\n]*(\/etc\/shadow|\/root\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials)/, message: 'Reading or transferring credentials', severity: 'blocking' },
  { id: 'exfil_upload', pattern: /\b(curl|wget|scp|rsync|ftp)\b[^\n]*\b(POST|--upload-file|-T)\b/, message: 'Potential data exfiltration', severity: 'blocking' },
  { id: 'reboot_now', pattern: /\b(shutdown|reboot|halt|poweroff)\b/, message: 'Host restart command (requires explicit human planning)', severity: 'warning' },
  { id: 'kernel_module_change', pattern: /\b(insmod|rmmod|modprobe)\b/, message: 'Kernel module change', severity: 'warning' },
];

interface ProcessResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  spawnError?: string;
}

function runTool(file: string, args: string[], input: string, timeoutMs: number): Promise<ProcessResult> {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    let child;
    try {
      child = spawn(file, args, { windowsHide: true });
    } catch (err) {
      resolve({ exitCode: null, stdout: '', stderr: '', timedOut: false, spawnError: (err as Error).message });
      return;
    }
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill('SIGKILL');
      } catch {
        /* ignore */
      }
      resolve({ exitCode: null, stdout, stderr, timedOut: true });
    }, timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
      if (stdout.length > 512 * 1024) stdout = stdout.slice(0, 512 * 1024);
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
      if (stderr.length > 256 * 1024) stderr = stderr.slice(0, 256 * 1024);
    });
    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ exitCode: null, stdout, stderr, timedOut: false, spawnError: (err as NodeJS.ErrnoException).code ?? err.message });
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ exitCode: code, stdout, stderr, timedOut: false });
    });
    child.stdin?.on('error', () => undefined);
    child.stdin?.end(input);
  });
}

interface ShellcheckEntry {
  line?: number;
  column?: number;
  level?: string;
  code?: number;
  message?: string;
}

export async function validateScript(input: {
  language: string;
  content: string;
  targetOs?: string;
  requiresReboot?: boolean;
}): Promise<ScriptValidationResult> {
  const started = Date.now();
  const checks: ValidationCheck[] = [];
  const blockingIssues: string[] = [];
  const scriptHash = sha256Hex(input.content);

  const addBlocking = (id: string, name: string, detail: string) => {
    checks.push({ id, name, severity: 'blocking', passed: false, detail });
    blockingIssues.push(detail);
  };

  if (!['bash', 'ansible', 'config'].includes(input.language)) {
    addBlocking('language_supported', 'Supported language', `Language "${input.language}" cannot be validated or executed`);
  } else {
    checks.push({ id: 'language_supported', name: 'Supported language', severity: 'info', passed: true, detail: input.language });
  }

  if (Buffer.byteLength(input.content, 'utf8') > config.remediation.maxScriptBytes) {
    addBlocking('script_size', 'Script size limit', `Script exceeds ${config.remediation.maxScriptBytes} bytes`);
  } else {
    checks.push({ id: 'script_size', name: 'Script size limit', severity: 'info', passed: true, detail: `${Buffer.byteLength(input.content, 'utf8')} bytes` });
  }

  if (/\u0000/.test(input.content)) {
    addBlocking('null_bytes', 'No null bytes', 'Script contains NUL bytes');
  } else {
    checks.push({ id: 'null_bytes', name: 'No null bytes', severity: 'info', passed: true, detail: 'clean' });
  }

  if (input.content.trim().length === 0) {
    addBlocking('non_empty', 'Non-empty script', 'Script is empty');
  }

  for (const rule of FORBIDDEN) {
    const match = rule.pattern.exec(input.content);
    if (match) {
      const line = input.content.slice(0, match.index).split('\n').length;
      const detail = `${rule.message} (line ${line})`;
      if (rule.severity === 'blocking') {
        addBlocking(`forbidden:${rule.id}`, 'Destructive pattern scan', detail);
      } else {
        checks.push({ id: `warning:${rule.id}`, name: 'Destructive pattern scan', severity: 'warning', passed: false, detail });
      }
    }
  }
  if (!checks.some((check) => check.id.startsWith('forbidden:'))) {
    checks.push({ id: 'forbidden_patterns', name: 'Destructive pattern scan', severity: 'info', passed: true, detail: 'No destructive patterns detected' });
  }

  checks.push({
    id: 'privileges',
    name: 'Privilege model',
    severity: 'info',
    passed: true,
    detail: 'Executed through the restricted adapter with sudo -n; the script cannot prompt for a password.',
  });

  let bashAvailable = false;
  let shellcheckAvailable = false;

  if (input.language === 'bash') {
    const syntax = await runTool('bash', ['-n'], input.content, 15000);
    if (syntax.spawnError) {
      checks.push({ id: 'bash_syntax', name: 'bash -n syntax check', severity: 'warning', passed: false, detail: `bash unavailable on validator host (${syntax.spawnError})` });
    } else {
      bashAvailable = true;
      const detail = syntax.exitCode === 0 ? 'Syntax OK' : `${syntax.stderr.trim().slice(0, 1500) || 'syntax error'}`;
      checks.push({ id: 'bash_syntax', name: 'bash -n syntax check', severity: syntax.exitCode === 0 ? 'info' : 'blocking', passed: syntax.exitCode === 0, detail });
      if (syntax.exitCode !== 0) blockingIssues.push(`bash -n failed: ${detail}`);
    }

    const shellcheck = await runTool('shellcheck', ['-f', 'json', '-'], input.content, 20000);
    if (shellcheck.spawnError) {
      checks.push({ id: 'shellcheck', name: 'shellcheck static analysis', severity: 'warning', passed: false, detail: `shellcheck unavailable (${shellcheck.spawnError})` });
    } else {
      shellcheckAvailable = true;
      let entries: ShellcheckEntry[] = [];
      try {
        const parsed = JSON.parse(shellcheck.stdout || '[]');
        entries = Array.isArray(parsed) ? parsed : [];
      } catch {
        checks.push({ id: 'shellcheck', name: 'shellcheck static analysis', severity: 'warning', passed: false, detail: 'shellcheck output could not be parsed' });
      }
      const errors = entries.filter((entry) => entry.level === 'error');
      const warnings = entries.filter((entry) => entry.level === 'warning');
      const infos = entries.filter((entry) => !['error', 'warning'].includes(entry.level ?? ''));
      if (entries.length > 0) {
        checks.push({
          id: 'shellcheck',
          name: 'shellcheck static analysis',
          severity: errors.length > 0 ? 'blocking' : warnings.length > 0 ? 'warning' : 'info',
          passed: errors.length === 0,
          detail:
            `${errors.length} error(s), ${warnings.length} warning(s), ${infos.length} info. ` +
            entries
              .slice(0, 8)
              .map((entry) => `L${entry.line ?? '?'} SC${entry.code ?? '?'} ${entry.message ?? ''}`)
              .join(' | ')
              .slice(0, 3000),
        });
        for (const error of errors) {
          blockingIssues.push(`shellcheck SC${error.code ?? '?'} (line ${error.line ?? '?'}): ${error.message ?? 'error'}`);
        }
      } else {
        checks.push({ id: 'shellcheck', name: 'shellcheck static analysis', severity: 'info', passed: true, detail: 'No findings' });
      }
    }
  } else if (input.language === 'ansible') {
    checks.push({ id: 'ansible_lint', name: 'Ansible syntax check', severity: 'warning', passed: false, detail: 'Ansible playbooks are not automatically validated in this build; a human must review them.' });
  } else {
    checks.push({ id: 'config_review', name: 'Configuration review', severity: 'warning', passed: false, detail: 'Configuration files cannot be executed automatically and require manual review.' });
  }

  let status: ScriptValidationResult['status'];
  if (blockingIssues.length > 0) {
    status = 'failed';
  } else if (input.language === 'bash' && !(bashAvailable && shellcheckAvailable) && !config.remediation.allowUnvalidatedScripts) {
    status = 'unverifiable';
    blockingIssues.push(
      'Independent validation tools (bash/shellcheck) are unavailable on the API host; execution is blocked by policy (set BABUSHKA_ALLOW_UNVALIDATED_SCRIPTS=true only in an isolated lab).',
    );
  } else {
    status = 'passed';
  }
  const result: ScriptValidationResult = {
    status,
    passed: status === 'passed',
    checks: checks.slice(0, 60),
    blockingIssues: blockingIssues.slice(0, 30),
    validatorVersion: VALIDATOR_VERSION,
    scriptHash,
    durationMs: Date.now() - started,
  };
  logger.info(
    { status: result.status, scriptHash: scriptHash.slice(0, 12), checks: checks.length, blockingIssues: blockingIssues.length },
    'remediation script validated',
  );
  return result;
}
