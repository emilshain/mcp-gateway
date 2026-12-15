import { createHash } from 'node:crypto';
import { Ajv2020, type ErrorObject, type ValidateFunction } from 'ajv/dist/2020.js';
import addFormatsModule from 'ajv-formats';

const addFormats = ((addFormatsModule as unknown as { default?: unknown }).default ?? addFormatsModule) as (
  ajv: Ajv2020,
) => void;

const ajv = new Ajv2020({ strict: false, allErrors: true, coerceTypes: false, useDefaults: false, validateFormats: true });
addFormats(ajv);

const cache = new Map<string, ValidateFunction | Error>();

function compile(schema: unknown): ValidateFunction {
  const json = JSON.stringify(schema);
  const key = createHash('sha256').update(json).digest('hex');
  let fn = cache.get(key);
  if (!fn) {
    try {
      const copy = JSON.parse(json) as Record<string, unknown>;
      // Upstreams may declare any draft; we always validate as 2020-12 and never fetch remote refs.
      delete copy.$schema;
      delete copy.$id;
      fn = ajv.compile(copy);
    } catch (err) {
      fn = err instanceof Error ? err : new Error(String(err));
    }
    if (cache.size > 2000) cache.clear();
    cache.set(key, fn);
  }
  if (fn instanceof Error) throw fn;
  return fn;
}

function describe(errors: ErrorObject[] | null | undefined): string {
  return (errors ?? [])
    .slice(0, 5)
    .map((e) => `${e.instancePath || '(root)'} ${e.message ?? 'is invalid'}`)
    .join('; ');
}

export type ValidationResult = { ok: true } | { ok: false; reason: string };

export function validateArguments(schema: unknown, args: unknown, label: string): ValidationResult {
  if (schema === undefined || schema === null) return { ok: true };
  let fn: ValidateFunction;
  try {
    fn = compile(schema);
  } catch (err) {
    // Fail closed: an uncompilable schema means we cannot prove the call is safe.
    return { ok: false, reason: `${label} schema could not be compiled: ${(err as Error).message}` };
  }
  return fn(args) ? { ok: true } : { ok: false, reason: `${label}: ${describe(fn.errors)}` };
}

export function assertSchemaCompiles(schema: unknown): void {
  compile(schema);
}
