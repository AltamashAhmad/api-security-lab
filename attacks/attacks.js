// The five attacks. Each run(fixes) starts a fresh API with the given fixes, attacks it,
// and returns { exploited, evidence }. The tests and the report script both use these.
const { startApp } = require('../test/helpers');
const tokens = require('../src/tokens');

async function withApp(options, fn) {
  const app = await startApp(options);
  try {
    return await fn(app);
  } finally {
    await app.close();
  }
}

const attacks = [
  {
    id: 'bola',
    title: 'Read and edit another customer\'s booking by changing the id',
    owasp: 'API1:2023 Broken Object Level Authorization',
    fix: 'bola',
    run: (fixes) => withApp({ fixes }, async (app) => {
      const bob = await app.login('bob');
      const read = await app.call('GET', '/bookings/1', { token: bob }); // booking 1 is alice's
      const edit = await app.call('PATCH', '/bookings/1', { token: bob, body: { note: 'changed by bob' } });
      const exploited = read.status === 200 || edit.status === 200;
      return { exploited, evidence: `bob GET /bookings/1 -> ${read.status}, PATCH -> ${edit.status}` };
    }),
  },
  {
    id: 'alg-none',
    title: 'Forge a staff token with alg "none" and no signature',
    owasp: 'API2:2023 Broken Authentication',
    fix: 'token',
    run: (fixes) => withApp({ fixes }, async (app) => {
      const forged = `${tokens.encode({ alg: 'none', typ: 'JWT' })}.${tokens.encode({ sub: 3, role: 'staff', exp: 4102444800 })}.`;
      const res = await app.call('GET', '/bookings/2', { rawToken: forged });
      return { exploited: res.status === 200, evidence: `forged token GET /bookings/2 -> ${res.status}` };
    }),
  },
  {
    id: 'expired-token',
    title: 'Keep using a token after it has expired',
    owasp: 'API2:2023 Broken Authentication',
    fix: 'token',
    run: (fixes) => {
      let clock = Date.parse('2026-12-11T09:00:00Z');
      return withApp({ fixes, now: () => clock }, async (app) => {
        const alice = await app.login('alice');
        clock += 16 * 60 * 1000; // 16 minutes later; tokens last 15
        const res = await app.call('GET', '/bookings', { token: alice });
        return { exploited: res.status === 200, evidence: `token used 16 min after login -> ${res.status}` };
      });
    },
  },
  {
    id: 'mass-assignment',
    title: 'Mark your own booking as paid and set its price to 0',
    owasp: 'API3:2023 Broken Object Property Level Authorization',
    fix: 'massAssignment',
    run: (fixes) => withApp({ fixes }, async (app) => {
      const alice = await app.login('alice');
      const res = await app.call('PATCH', '/bookings/1', { token: alice, body: { status: 'paid', price: 0 } });
      const stored = app.store.bookings.get(1);
      const exploited = stored.status === 'paid' || stored.price === 0;
      return { exploited, evidence: `PATCH {status:"paid",price:0} -> ${res.status}; stored status=${stored.status}, price=${stored.price}` };
    }),
  },
  {
    id: 'double-booking',
    title: 'Book the same slot twice with 20 requests sent at once',
    owasp: 'API6:2023 Unrestricted Access to Sensitive Business Flows (race condition, CWE-362)',
    fix: 'race',
    run: (fixes) => withApp({ fixes }, async (app) => {
      const [alice, bob] = [await app.login('alice'), await app.login('bob')];
      const slot = '2027-02-14T20:00';
      const results = await Promise.all(Array.from({ length: 20 }, (_, i) =>
        app.call('POST', '/bookings', { token: i % 2 ? bob : alice, body: { slot } })));
      const created = results.filter((r) => r.status === 201).length;
      const stored = [...app.store.bookings.values()].filter((b) => b.slot === slot).length;
      return { exploited: stored > 1, evidence: `20 parallel requests -> ${created} x 201, ${stored} bookings stored for one slot` };
    }),
  },
  {
    id: 'password-guessing',
    title: 'Guess a password 30 times with nothing slowing you down',
    owasp: 'API4:2023 Unrestricted Resource Consumption (no login rate limit)',
    fix: 'loginRateLimit',
    run: (fixes) => withApp({ fixes }, async (app) => {
      const codes = [];
      for (let i = 0; i < 30; i++) {
        const res = await app.call('POST', '/login', { body: { username: 'alice', password: `guess-${i}` } });
        codes.push(res.status);
      }
      const right = await app.call('POST', '/login', { body: { username: 'alice', password: 'alice-demo-pass' } });
      const limited = codes.filter((c) => c === 429).length;
      return {
        exploited: limited === 0 && right.status === 200,
        evidence: `30 wrong guesses -> ${codes.filter((c) => c === 401).length} x 401, ${limited} x 429; right password next -> ${right.status}`,
      };
    }),
  },
];

module.exports = { attacks };
