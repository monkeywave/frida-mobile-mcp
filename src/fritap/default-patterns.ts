/**
 * friTap's shipped byte patterns (friTap/patterns/default_*.json in the pip package).
 *
 * friTap's Python host always deep-merges these files, puts the user's pattern file on top and sends
 * the result to the agent (friTap/patterns/loader.py). The agent bundle does not contain them, so
 * capture_tls does the same when the pip package supplies the agent; a downloaded or
 * FRITAP_AGENT_PATH bundle comes without them and only gets the user's patterns.
 */
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { log } from '../helpers/logger.js';

type JsonObject = Record<string, unknown>;

/** The TLS base file; loader.py merges it first so the per-protocol files layer on top. */
const BASE_PATTERN_FILE = 'default_patterns.json';
const DEFAULT_PATTERN_FILE = /^default_.*\.json$/;

export interface DefaultPatterns {
  /** The merged patterns, or null when there is no usable file. */
  patterns: JsonObject | null;
  /** One entry per file that was skipped (unreadable, invalid JSON, not an object). */
  warnings: string[];
}

/** Load and merge `patternsDir`/default_*.json in loader.py's order. Bad files are skipped with a warning. */
export function loadDefaultPatterns(patternsDir: string): DefaultPatterns {
  const warnings: string[] = [];
  let patterns: JsonObject | null = null;
  for (const name of defaultPatternFiles(patternsDir)) {
    const file = path.join(patternsDir, name);
    try {
      patterns = mergePatterns(patterns ?? {}, readJsonObject(file));
    } catch (err) {
      const warning = `friTap default patterns ${file} were skipped: ${err instanceof Error ? err.message : String(err)}`;
      log('warn', warning);
      warnings.push(warning);
    }
  }
  return { patterns, warnings };
}

/** default_patterns.json first, then the others by name; empty when the directory is missing. */
function defaultPatternFiles(patternsDir: string): string[] {
  let names: string[];
  try {
    names = readdirSync(patternsDir).filter((name) => DEFAULT_PATTERN_FILE.test(name)).sort();
  } catch (err) {
    log('debug', `No friTap default patterns in ${patternsDir}: ${String(err)}`);
    return [];
  }
  return [...names.filter((name) => name === BASE_PATTERN_FILE), ...names.filter((name) => name !== BASE_PATTERN_FILE)];
}

function readJsonObject(file: string): JsonObject {
  const parsed: unknown = JSON.parse(readFileSync(file, 'utf8'));
  if (!isJsonObject(parsed)) throw new Error('not a JSON object');
  return parsed;
}

/** Recursively merge `override` over `base` (PatternLoader.deep_merge): only leaf values are replaced. */
export function mergePatterns(base: JsonObject, override: JsonObject): JsonObject {
  // A Map keeps a "__proto__" key from the JSON a plain entry.
  const merged = new Map(Object.entries(base));
  for (const [key, value] of Object.entries(override)) {
    const current = merged.get(key);
    merged.set(key, isJsonObject(current) && isJsonObject(value) ? mergePatterns(current, value) : value);
  }
  return Object.fromEntries(merged);
}

/**
 * The `patterns` value for the agent: the user's (object or JSON string, already validated by
 * validateFritapHookJson) merged over the defaults. Without defaults it is passed through unchanged.
 */
export function patternsForAgent(defaults: JsonObject | undefined, userPatterns: unknown): unknown {
  if (!defaults) return userPatterns;
  if (userPatterns === undefined) return defaults;
  const user: unknown = typeof userPatterns === 'string' ? JSON.parse(userPatterns) : userPatterns;
  return isJsonObject(user) ? mergePatterns(defaults, user) : defaults;
}

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
