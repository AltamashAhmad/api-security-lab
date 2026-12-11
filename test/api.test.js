// Normal use of the API. These must pass with no fixes and with every fix on.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp } = require('./helpers');
const { ALL_FIXES } = require('../src/fixes');

for (const [mode, fixes] of [['vulnerable', []], ['fixed', ALL_FIXES]]) {
  test(`${mode}: normal booking flow works`, async (t) => {
    const app = await startApp({ fixes });
    t.after(app.close);

    assert.equal((await app.call('POST', '/login', { body: { username: 'alice', password: 'wrong' } })).status, 401);
    assert.equal((await app.call('GET', '/bookings')).status, 401);

    const alice = await app.login('alice');
    const mine = await app.call('GET', '/bookings', { token: alice });
    assert.equal(mine.status, 200);
    assert.deepEqual(mine.body.map((b) => b.id), [1, 3, 5]);

    assert.equal((await app.call('GET', '/bookings/1', { token: alice })).status, 200);
    assert.equal((await app.call('GET', '/bookings/999', { token: alice })).status, 404);

    const edit = await app.call('PATCH', '/bookings/1', { token: alice, body: { note: 'window seat', guests: 3 } });
    assert.equal(edit.status, 200);
    assert.equal(edit.body.note, 'window seat');
    assert.equal(edit.body.guests, 3);

    const made = await app.call('POST', '/bookings', { token: alice, body: { slot: '2027-01-05T18:00' } });
    assert.equal(made.status, 201);
    assert.equal(made.body.userId, 1);
    const again = await app.call('POST', '/bookings', { token: alice, body: { slot: '2027-01-05T18:00' } });
    assert.equal(again.status, 409);
  });

  test(`${mode}: staff can read any booking`, async (t) => {
    const app = await startApp({ fixes });
    t.after(app.close);
    const sara = await app.login('sara');
    assert.equal((await app.call('GET', '/bookings/2', { token: sara })).status, 200);
  });
}

test('oversized and malformed bodies are rejected', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const big = await app.call('POST', '/login', { body: { username: 'x'.repeat(20_000) } });
  assert.equal(big.status, 413);

  const port = app.server.address().port;
  const bad = await fetch(`http://127.0.0.1:${port}/login`, { method: 'POST', body: '{not json' });
  assert.equal(bad.status, 400);
});

test('fixed: a customer gets 404 for another customer\'s booking, same as a missing one', async (t) => {
  const app = await startApp({ fixes: ALL_FIXES });
  t.after(app.close);
  const bob = await app.login('bob');
  const other = await app.call('GET', '/bookings/1', { token: bob });
  const missing = await app.call('GET', '/bookings/999', { token: bob });
  assert.equal(other.status, 404);
  assert.deepEqual(other.body, missing.body);
});

test('fixed: booking edits accept only note and guests, with valid values', async (t) => {
  const app = await startApp({ fixes: ALL_FIXES });
  t.after(app.close);
  const alice = await app.login('alice');
  const cases = [
    [{ status: 'paid' }, 400],
    [{ userId: 2 }, 400],
    [{ __proto__: { isAdmin: true }, note: 'x' }, 200], // JSON.stringify drops __proto__, so only note arrives
    [JSON.parse('{"__proto__": {"isAdmin": true}}'), 400],
    [{ guests: 0 }, 400],
    [{ guests: 2.5 }, 400],
    [{ note: 'y'.repeat(201) }, 400],
    [[1, 2], 400],
    [{ guests: 4, note: 'ok' }, 200],
  ];
  for (const [body, status] of cases) {
    const res = await app.call('PATCH', '/bookings/1', { token: alice, body });
    assert.equal(res.status, status, JSON.stringify(body));
  }
  const stored = app.store.bookings.get(1);
  assert.equal(stored.status, 'pending');
  assert.equal(stored.price, 120);
  assert.equal(stored.guests, 4);
  assert.equal({}.isAdmin, undefined);
});

test('fixed: parallel requests for one slot give one 201, and a cancelled slot can be booked again', async (t) => {
  const app = await startApp({ fixes: ALL_FIXES, paymentDelayMs: 5 });
  t.after(app.close);
  const alice = await app.login('alice');
  const slot = '2027-03-01T12:00';
  const results = await Promise.all([1, 2, 3].map(() => app.call('POST', '/bookings', { token: alice, body: { slot } })));
  assert.deepEqual(results.map((r) => r.status).sort(), [201, 409, 409]);
  // cancelling frees the slot for a new booking
  app.store.bookings.get(results.find((r) => r.status === 201).body.id).status = 'cancelled';
  assert.equal((await app.call('POST', '/bookings', { token: alice, body: { slot } })).status, 201);
});

test('fixed: login is blocked after 5 failures, with Retry-After, until the window ends', async (t) => {
  let clock = Date.parse('2026-12-11T09:00:00Z');
  const app = await startApp({ fixes: ALL_FIXES, now: () => clock });
  t.after(app.close);
  const codes = [];
  for (let i = 0; i < 7; i++) {
    codes.push((await app.call('POST', '/login', { body: { username: 'alice', password: 'nope' } })).status);
  }
  assert.deepEqual(codes, [401, 401, 401, 401, 401, 429, 429]);
  assert.equal((await app.call('POST', '/login', { body: { username: 'alice', password: 'alice-demo-pass' } })).status, 429);
  assert.equal((await app.call('POST', '/login', { body: { username: 'bob', password: 'bob-demo-pass' } })).status, 200);
  clock += 15 * 60 * 1000;
  assert.equal((await app.call('POST', '/login', { body: { username: 'alice', password: 'alice-demo-pass' } })).status, 200);
});
