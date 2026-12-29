import { classifyIndicatorType, normalizeObservableValue, type ObservableType } from './network';

export interface ParsedStixPattern {
  ok: boolean;
  type?: ObservableType;
  value?: string;
  reason?: string;
}

const COMPARISON_RE = /\[([a-z0-9-]+):([a-z0-9_.'-]+)\s*=\s*'([^']+)'\]/gi;

/**
 * Extract a single observable equality from a STIX 2.x pattern.
 * Patterns combining several observables with AND/OR are intentionally not
 * treated as a match on any one of them: doing so would create false positives.
 */
export function parseStixPattern(pattern: string): ParsedStixPattern {
  if (!pattern || typeof pattern !== 'string') return { ok: false, reason: 'missing pattern' };
  const comparisons = [...pattern.matchAll(COMPARISON_RE)];
  if (comparisons.length === 0) return { ok: false, reason: 'unsupported pattern syntax' };
  const operators = pattern.replace(COMPARISON_RE, ' ').replace(/[()[\]]/g, ' ').trim();
  const hasBooleanOperators = /\b(AND|OR|FOLLOWEDBY)\b/i.test(operators);
  if (comparisons.length > 1 || hasBooleanOperators) {
    return { ok: false, reason: 'multi-observable pattern is not eligible for single-indicator matching' };
  }
  const [, objectType, property, rawValue] = comparisons[0];
  if (!objectType || !property || rawValue === undefined) return { ok: false, reason: 'malformed comparison' };
  const specifier = `${objectType.toLowerCase()}:${property.toLowerCase()}`;
  let mappedType: ObservableType | null = null;
  if (specifier.startsWith('ipv4-addr:value')) mappedType = 'ipv4';
  else if (specifier.startsWith('ipv6-addr:value')) mappedType = 'ipv6';
  else if (specifier.startsWith('domain-name:value')) mappedType = 'domain';
  else if (specifier.startsWith('url:value')) mappedType = 'url';
  else if (specifier.startsWith('email-addr:value')) mappedType = 'email';
  else if (specifier.startsWith('file:hashes')) {
    mappedType = classifyIndicatorType(property, rawValue);
  } else if (specifier.startsWith('vulnerability:name')) mappedType = 'cve';
  if (!mappedType) return { ok: false, reason: `unsupported object type ${objectType}:${property}` };
  const validated = classifyIndicatorType(mappedType, rawValue);
  if (!validated) return { ok: false, reason: 'value does not validate for its object type' };
  return { ok: true, type: validated, value: normalizeObservableValue(validated, rawValue) };
}
