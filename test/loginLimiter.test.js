const test = require('node:test');
const assert = require('node:assert/strict');
const { createLoginLimiter } = require('../src/loginLimiter');

test('blocks after the limit, then allows again when the window ends', () => {
  const limiter = createLoginLimiter({ maxFailures: 3, windowMs: 60_000 });
  for (let i = 0; i < 3; i++) {
    assert.equal(limiter.blockedFor('k', 1000), 0);
    limiter.recordFailure('k', 1000);
  }
  assert.equal(limiter.blockedFor('k', 1000), 60);
  assert.equal(limiter.blockedFor('k', 31_000), 30);
  assert.equal(limiter.blockedFor('other', 1000), 0);
  assert.equal(limiter.blockedFor('k', 61_000), 0);
});

test('a successful login resets the count', () => {
  const limiter = createLoginLimiter({ maxFailures: 2, windowMs: 60_000 });
  limiter.recordFailure('k', 0);
  limiter.reset('k');
  limiter.recordFailure('k', 0);
  assert.equal(limiter.blockedFor('k', 0), 0);
});

test('memory stays bounded', () => {
  const limiter = createLoginLimiter({ maxFailures: 1, windowMs: 60_000, maxKeys: 100 });
  for (let i = 0; i < 1000; i++) limiter.recordFailure(`k${i}`, 0);
  assert.equal(limiter.blockedFor('k0', 0), 0); // evicted
  assert.ok(limiter.blockedFor('k999', 0) > 0);
});
