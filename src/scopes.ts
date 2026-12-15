// Scopes look like "tool:<upstream>/<tool>" where either part may use "*" globs.
export const SCOPE_RE = /^tool:[a-z0-9*][a-z0-9*-]*\/[A-Za-z0-9_.*-]+$/;

// Upstream ids cannot contain "_", so "<upstream>__<tool>" splits unambiguously.
export const TOOL_SEPARATOR = '__';

export function exposedToolName(upstreamId: string, tool: string): string {
  return `${upstreamId}${TOOL_SEPARATOR}${tool}`;
}

export function parseExposedToolName(name: string): { upstreamId: string; tool: string } | undefined {
  const i = name.indexOf(TOOL_SEPARATOR);
  if (i <= 0) return undefined;
  return { upstreamId: name.slice(0, i), tool: name.slice(i + TOOL_SEPARATOR.length) };
}

const globCache = new Map<string, RegExp>();

export function globToRegExp(glob: string): RegExp {
  let re = globCache.get(glob);
  if (!re) {
    const body = glob.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\/]/g, '\\$&')).join('.*');
    re = new RegExp(`^${body}$`);
    globCache.set(glob, re);
  }
  return re;
}

export function globMatch(glob: string, value: string): boolean {
  return globToRegExp(glob).test(value);
}

export function toolRef(upstreamId: string, tool: string): string {
  return `${upstreamId}/${tool}`;
}

export function hasToolScope(scopes: readonly string[], upstreamId: string, tool: string): boolean {
  const wanted = `tool:${toolRef(upstreamId, tool)}`;
  return scopes.some((s) => globMatch(s, wanted));
}

/**
 * A requested scope is grantable when an allowed glob matches it with the requested
 * "*" treated literally. Every "*" in the request must then be absorbed by a wildcard
 * in the allowed pattern, so every expansion of the request is also allowed.
 */
export function narrowScopes(requested: readonly string[], allowed: readonly string[]): {
  granted: string[];
  rejected: string[];
} {
  const granted: string[] = [];
  const rejected: string[] = [];
  for (const scope of new Set(requested)) {
    if (SCOPE_RE.test(scope) && allowed.some((a) => globMatch(a, scope))) granted.push(scope);
    else rejected.push(scope);
  }
  return { granted, rejected };
}
