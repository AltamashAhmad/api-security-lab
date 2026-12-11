const test = require('node:test');
const assert = require('node:assert/strict');
const tokens = require('../src/tokens');

const secret = 'test-secret';
const now = Date.parse('2026-12-11T09:00:00Z');
const exp = now / 1000 + 60;

test('a fresh HS256 token verifies', () => {
  assert.deepEqual(tokens.verify(tokens.sign({ sub: 1, exp }, secret), secret, now), { sub: 1, exp });
});

test('verify rejects wrong secret, tampered payload, alg none, missing or past exp, junk', () => {
  const good = tokens.sign({ sub: 1, exp }, secret);
  const [h, , s] = good.split('.');
  assert.equal(tokens.verify(tokens.sign({ sub: 1, exp }, 'other'), secret, now), null);
  assert.equal(tokens.verify(`${h}.${tokens.encode({ sub: 3, exp })}.${s}`, secret, now), null);
  assert.equal(tokens.verify(`${tokens.encode({ alg: 'none' })}.${tokens.encode({ sub: 1, exp })}.`, secret, now), null);
  assert.equal(tokens.verify(tokens.sign({ sub: 1 }, secret), secret, now), null);
  assert.equal(tokens.verify(good, secret, (exp + 1) * 1000), null);
  for (const junk of ['', 'a.b', 'a.b.c.d', '%%%.%%%.%%%']) assert.equal(tokens.verify(junk, secret, now), null);
});
