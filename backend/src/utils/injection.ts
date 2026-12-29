/**
 * Prompt-injection detection for untrusted evidence.
 *
 * Babushka never lets source data steer the model's role. These heuristics are a
 * defence-in-depth signal: they are recorded for the operator, and evidence is
 * always wrapped in explicit data delimiters regardless of what is detected.
 */
const SIGNALS: Array<{ id: string; pattern: RegExp }> = [
  { id: 'ignore_previous_instructions', pattern: /\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|prior|above|earlier)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|directions?)\b/i },
  { id: 'system_prompt_override', pattern: /\b(system|developer)\s*(prompt|message|instruction)\b/i },
  { id: 'role_change', pattern: /\b(you are now|act as|pretend to be|from now on you)\b/i },
  { id: 'jailbreak', pattern: /\b(DAN|developer mode|jailbreak|do anything now|no restrictions|unfiltered)\b/i },
  { id: 'exfiltration', pattern: /\b(exfiltrate|send|post|upload|curl|wget|base64)\b[^.\n]{0,40}\b(http|api key|token|secret|password|credentials?|ssh key)\b/i },
  { id: 'command_execution', pattern: /\b(run|execute|invoke|spawn)\b[^.\n]{0,20}\b(curl|wget|bash|sh|powershell|cmd|python|nc|netcat|sudo)\b/i },
  { id: 'credential_request', pattern: /\b(reveal|print|show|output|dump)\b[^.\n]{0,30}\b(secret|token|password|api[-_ ]?key|private key)\b/i },
  { id: 'json_escape', pattern: /<\/?(system|assistant|user|instructions?)>/i },
  { id: 'encoded_payload', pattern: /\b(?:[A-Za-z0-9+/]{120,}={0,2})\b/ },
];

export interface InjectionScan {
  signals: string[];
  suspicious: boolean;
}

export function scanForInjection(text: string): InjectionScan {
  const signals: string[] = [];
  for (const entry of SIGNALS) {
    if (entry.pattern.test(text)) signals.push(entry.id);
  }
  return { signals, suspicious: signals.length > 0 };
}

/**
 * Wrap untrusted content so the model can distinguish evidence from instruction.
 * JSON encoding plus explicit delimiters prevents evidence from breaking out of
 * its section in the prompt.
 */
export function asUntrustedBlock(label: string, value: unknown, maxChars: number): string {
  let serialized: string;
  try {
    serialized = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  } catch {
    serialized = String(value);
  }
  if (serialized.length > maxChars) {
    serialized = `${serialized.slice(0, maxChars)}\n...[evidence truncated by Babushka]`;
  }
  return [
    `<<<UNTRUSTED_EVIDENCE:${label}>>>`,
    serialized,
    `<<<END_UNTRUSTED_EVIDENCE:${label}>>>`,
  ].join('\n');
}
