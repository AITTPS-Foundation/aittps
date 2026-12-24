import { utf8 } from './encoding.ts';
import { AittpsError } from './errors.ts';

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type JsonObject = { [key: string]: Json };

export const MAX_JSON_BYTES = 64 * 1024;
export const MAX_JSON_DEPTH = 16;

function bad(message: string): never {
  throw new AittpsError('invalid_request', message);
}

/**
 * Strict JSON parser (section 3). Rejects input over 64 KB, nesting deeper than 16 levels
 * and duplicate keys. `JSON.parse` silently keeps the last duplicate, which would let two
 * readers of one signed object disagree about what was signed.
 */
export function parseJson(text: string, limits: { maxBytes?: number; maxDepth?: number } = {}): Json {
  const maxBytes = limits.maxBytes ?? MAX_JSON_BYTES;
  const maxDepth = limits.maxDepth ?? MAX_JSON_DEPTH;
  if (text.length > maxBytes || utf8(text).length > maxBytes) bad('JSON is too large.');

  let i = 0;
  const number = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

  const skip = (): void => {
    for (;;) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) i++;
      else return;
    }
  };

  const string = (): string => {
    const start = i;
    i++;
    for (;;) {
      if (i >= text.length) bad('JSON is not valid.');
      const c = text.charCodeAt(i);
      if (c === 0x5c) i += 2;
      else if (c === 0x22) break;
      else i++;
    }
    i++;
    try {
      return JSON.parse(text.slice(start, i)) as string;
    } catch {
      return bad('JSON is not valid.');
    }
  };

  const value = (depth: number): Json => {
    skip();
    const ch = text.charAt(i);
    if (ch === '{') {
      if (depth >= maxDepth) bad('JSON is nested too deeply.');
      i++;
      const out: JsonObject = {};
      const seen = new Set<string>();
      skip();
      if (text.charAt(i) === '}') {
        i++;
        return out;
      }
      for (;;) {
        skip();
        if (text.charAt(i) !== '"') bad('JSON is not valid.');
        const key = string();
        if (seen.has(key)) bad('JSON has a duplicate key.');
        if (key === '__proto__') bad('JSON has a forbidden key.');
        seen.add(key);
        skip();
        if (text.charAt(i) !== ':') bad('JSON is not valid.');
        i++;
        out[key] = value(depth + 1);
        skip();
        const next = text.charAt(i);
        i++;
        if (next === '}') return out;
        if (next !== ',') bad('JSON is not valid.');
      }
    }
    if (ch === '[') {
      if (depth >= maxDepth) bad('JSON is nested too deeply.');
      i++;
      const out: Json[] = [];
      skip();
      if (text.charAt(i) === ']') {
        i++;
        return out;
      }
      for (;;) {
        out.push(value(depth + 1));
        skip();
        const next = text.charAt(i);
        i++;
        if (next === ']') return out;
        if (next !== ',') bad('JSON is not valid.');
      }
    }
    if (ch === '"') return string();
    if (text.startsWith('true', i)) {
      i += 4;
      return true;
    }
    if (text.startsWith('false', i)) {
      i += 5;
      return false;
    }
    if (text.startsWith('null', i)) {
      i += 4;
      return null;
    }
    number.lastIndex = i;
    const match = number.exec(text);
    if (!match) bad('JSON is not valid.');
    i += match[0].length;
    return Number(match[0]);
  };

  const result = value(0);
  skip();
  if (i !== text.length) bad('JSON is not valid.');
  return result;
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * RFC 8785 canonical JSON, limited to what signed aittps objects may contain: integers only,
 * no floats. For that subset `JSON.stringify` already produces the RFC 8785 number and string
 * forms, and sorting keys by UTF-16 code unit is JavaScript's default string order.
 */
export function canonicalize(value: Json): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isSafeInteger(value)) bad('Signed objects may contain integers only.');
      return String(value === 0 ? 0 : value);
    case 'string':
      if (LONE_SURROGATE.test(value)) bad('Text is not valid Unicode.');
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
      const keys = Object.keys(value).sort();
      return '{' + keys.map((k) => canonicalize(k) + ':' + canonicalize(value[k] as Json)).join(',') + '}';
    }
    default:
      return bad('Value cannot be written as canonical JSON.');
  }
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Fails closed on any member the schema does not name. */
export function onlyKeys(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(value).every((key) => allowed.includes(key));
}
