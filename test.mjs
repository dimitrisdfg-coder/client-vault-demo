import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const V = createRequire(import.meta.url)('./vault.js');

const records = [{ name: 'Example Studio', stage: 'lead', note: 'synthetic' }];
const PASS = 'synthetic-test-passphrase';

test('clean drops prototype keys', () => {
  const out = V.clean(JSON.parse('{"a":1,"__proto__":{"admin":true},"constructor":2}'));
  assert.deepEqual(out, { a: 1 });
  assert.equal({}.admin, undefined);
});
test('records are rebuilt from known fields', () => {
  assert.deepEqual(V.sanitizeRecords([{ name: 'A', stage: 'root', extra: 1 }, { note: 'no name' }, null]), [{ name: 'A', stage: 'lead', note: '' }]);
  assert.deepEqual(V.sanitizeRecords('not a list'), []);
});
test('text that looks like a secret is detected', () => {
  assert.equal(V.hasSecret({ note: 'password: not-a-real-one' }), true);
  assert.equal(V.hasSecret([{ note: 'call them on Tuesday' }]), false);
});
test('html is escaped', () => assert.equal(V.escapeHtml('<img onerror=x>'), '&lt;img onerror=x&gt;'));
test('encrypted export round trip', async () => {
  const file = await V.encrypt(records, PASS);
  assert.equal(JSON.stringify(file).includes('Example Studio'), false);
  assert.deepEqual(await V.decrypt(file, PASS), records);
});
test('wrong passphrase, changed file and short passphrase are refused', async () => {
  const file = await V.encrypt(records, PASS);
  await assert.rejects(V.decrypt(file, 'another-passphrase'));
  const last = file.data.length - 8;
  const changed = { ...file, data: file.data.slice(0, last) + (file.data[last] === 'A' ? 'B' : 'A') + file.data.slice(last + 1) };
  await assert.rejects(V.decrypt(changed, PASS));
  await assert.rejects(V.encrypt(records, 'short'));
  await assert.rejects(V.decrypt({ format: 'other' }, PASS));
});
