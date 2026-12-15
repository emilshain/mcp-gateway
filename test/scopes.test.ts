import assert from 'node:assert/strict';
import { test } from 'node:test';
import { globMatch, hasToolScope, narrowScopes, parseExposedToolName } from '../src/scopes.js';
import { redact } from '../src/audit.js';
import { validateArguments } from '../src/validation.js';

test('glob matching escapes regex metacharacters', () => {
  assert.ok(globMatch('docs/*', 'docs/read_file'));
  assert.ok(!globMatch('docs/read.file', 'docs/readXfile'));
  assert.ok(globMatch('*/read_*', 'ops/read_logs'));
});

test('requested scopes can only narrow the ceiling', () => {
  const allowed = ['tool:docs/*', 'tool:billing/get_invoice'];
  assert.deepEqual(narrowScopes(['tool:docs/read_file', 'tool:docs/read_*'], allowed), {
    granted: ['tool:docs/read_file', 'tool:docs/read_*'],
    rejected: [],
  });
  assert.deepEqual(narrowScopes(['tool:billing/*'], allowed).rejected, ['tool:billing/*']);
  assert.deepEqual(narrowScopes(['tool:*/*'], allowed).rejected, ['tool:*/*']);
  assert.deepEqual(narrowScopes(['admin'], ['tool:*/*']).rejected, ['admin']);
});

test('tool scope check', () => {
  assert.ok(hasToolScope(['tool:docs/*'], 'docs', 'read_file'));
  assert.ok(!hasToolScope(['tool:docs/*'], 'ops', 'run_command'));
});

test('exposed tool names split on the first separator', () => {
  assert.deepEqual(parseExposedToolName('docs__read__file'), { upstreamId: 'docs', tool: 'read__file' });
  assert.equal(parseExposedToolName('__x'), undefined);
  assert.equal(parseExposedToolName('nosep'), undefined);
});

test('audit redaction removes secrets and truncates', () => {
  const r = redact({ password: 'x', nested: { api_key: 'y', ok: 'z'.repeat(600) } }) as any;
  assert.equal(r.password, '[redacted]');
  assert.equal(r.nested.api_key, '[redacted]');
  assert.ok(r.nested.ok.length < 600);
});

test('argument validation fails closed on bad schemas', () => {
  assert.deepEqual(validateArguments({ type: 'object' }, {}, 's'), { ok: true });
  assert.equal(validateArguments({ type: 'object', properties: { a: { type: 'nope' } } }, {}, 's').ok, false);
  const r = validateArguments({ type: 'object', properties: { n: { maximum: 3 } } }, { n: 4 }, 's');
  assert.equal(r.ok, false);
});
