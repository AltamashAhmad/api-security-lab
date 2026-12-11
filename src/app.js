// Booking API on plain node:http (no framework, so every security decision is in this file).
//
// createApp({ fixes }) builds the server. `fixes` is a list of fix names to switch on.
// With no fixes the API has five deliberate flaws; the tests exploit each one, and
// the fixes (added one per branch) block them.
const http = require('node:http');
const { createStore, checkPassword } = require('./store');
const { createLoginLimiter } = require('./loginLimiter');
const tokens = require('./tokens');

const TOKEN_TTL_SECONDS = 15 * 60;
const MAX_BODY_BYTES = 10 * 1024;

function send(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size <= MAX_BODY_BYTES) chunks.push(c); // past the limit: keep reading, stop storing
    });
    req.on('end', () => {
      if (size > MAX_BODY_BYTES) return reject(Object.assign(new Error('body too large'), { status: 413 }));
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch {
        reject(Object.assign(new Error('invalid JSON'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

const EDITABLE_FIELDS = {
  note: (v) => typeof v === 'string' && v.length <= 200,
  guests: (v) => Number.isInteger(v) && v >= 1 && v <= 8,
};

// Returns an error message, or null when every field is allowed and valid.
function checkEditableFields(changes) {
  if (!changes || typeof changes !== 'object' || Array.isArray(changes)) return 'body must be a JSON object';
  const notAllowed = Object.keys(changes).filter((k) => !Object.hasOwn(EDITABLE_FIELDS, k));
  if (notAllowed.length) return `fields not allowed: ${notAllowed.join(', ')}`;
  const invalid = Object.keys(changes).filter((k) => !EDITABLE_FIELDS[k](changes[k]));
  if (invalid.length) return `invalid value for: ${invalid.join(', ')}`;
  return null;
}

// Stands in for a slow call made while booking (payment provider, database round trip).
const holdPayment = (ms) => new Promise((r) => setTimeout(r, ms));

function createApp({ fixes = [], secret = 'dev-only-secret', now = () => Date.now(), paymentDelayMs = 10 } = {}) {
  const fixed = new Set(fixes);
  const store = createStore();
  const slotsBeingBooked = new Set(); // used by the race fix
  const loginLimiter = createLoginLimiter({ maxFailures: 5, windowMs: 15 * 60 * 1000 });

  function currentUser(req) {
    const header = req.headers.authorization || '';
    if (!header.startsWith('Bearer ')) return null;
    const token = header.slice(7);
    // FIX "token": strict verification instead of trusting the token's own header.
    const payload = fixed.has('token') ? tokens.verify(token, secret, now()) : tokens.verifyUnsafe(token, secret);
    return payload && store.users.find((u) => u.id === payload.sub);
  }

  async function login(req, res) {
    const { username, password } = await readJson(req);
    // FIX "loginRateLimit": at most 5 failed logins per username and client address in a
    // 15 minute window. Checked before the password hash, so blocked guesses cost no CPU.
    const key = `${String(username).toLowerCase()}|${req.socket.remoteAddress}`;
    if (fixed.has('loginRateLimit')) {
      const waitSeconds = loginLimiter.blockedFor(key, now());
      if (waitSeconds > 0) {
        res.setHeader('Retry-After', String(waitSeconds));
        return send(res, 429, { error: 'too many failed logins, try again later' });
      }
    }
    const user = store.findUser(String(username));
    if (!user || !checkPassword(String(password), user.password)) {
      if (fixed.has('loginRateLimit')) loginLimiter.recordFailure(key, now());
      return send(res, 401, { error: 'wrong username or password' });
    }
    if (fixed.has('loginRateLimit')) loginLimiter.reset(key);
    const exp = Math.floor(now() / 1000) + TOKEN_TTL_SECONDS;
    return send(res, 200, { token: tokens.sign({ sub: user.id, role: user.role, exp }, secret) });
  }

  // FIX "bola": one ownership check used by every route that takes a booking id.
  // Someone else's booking gets the same 404 as a missing one, so ids can't be probed.
  function findBookingFor(user, id) {
    const booking = store.bookings.get(id);
    if (!booking) return null;
    if (fixed.has('bola') && booking.userId !== user.id && user.role !== 'staff') return null;
    return booking;
  }

  function getBooking(user, id, res) {
    const booking = findBookingFor(user, id);
    if (!booking) return send(res, 404, { error: 'not found' });
    return send(res, 200, booking);
  }

  async function updateBooking(user, id, req, res) {
    const booking = findBookingFor(user, id);
    if (!booking) return send(res, 404, { error: 'not found' });
    const changes = await readJson(req);
    if (fixed.has('massAssignment')) {
      // FIX "massAssignment": customers may change only these fields, with checked values.
      // status and price are changed by the payment flow, never by this route.
      const problem = checkEditableFields(changes);
      if (problem) return send(res, 400, { error: problem });
    }
    Object.assign(booking, changes);
    return send(res, 200, booking);
  }

  async function createBooking(user, req, res) {
    const { slot } = await readJson(req);
    if (typeof slot !== 'string') return send(res, 400, { error: 'slot is required' });
    if (!fixed.has('race')) {
      // VULNERABLE: check, then wait, then insert. Requests that arrive during the wait
      // all pass the check before any of them inserts (time-of-check to time-of-use).
      if (store.slotTaken(slot)) return send(res, 409, { error: 'slot already booked' });
      await holdPayment(paymentDelayMs);
      return send(res, 201, insertBooking(user, slot));
    }
    // FIX "race": claim the slot before the first await. Node runs this check-and-claim
    // without interruption, so only one request can hold a slot. (With Postgres the same
    // job is done by a unique index on the slot or SELECT ... FOR UPDATE in a transaction.)
    if (store.slotTaken(slot) || slotsBeingBooked.has(slot)) return send(res, 409, { error: 'slot already booked' });
    slotsBeingBooked.add(slot);
    try {
      await holdPayment(paymentDelayMs);
      return send(res, 201, insertBooking(user, slot));
    } finally {
      slotsBeingBooked.delete(slot);
    }
  }

  function insertBooking(user, slot) {
    const booking = { id: store.nextId++, userId: user.id, slot, guests: 2, note: '', price: 120, status: 'pending' };
    store.bookings.set(booking.id, booking);
    return booking;
  }

  async function route(req, res) {
    const { pathname } = new URL(req.url, 'http://localhost');

    if (req.method === 'POST' && pathname === '/login') return login(req, res);

    const user = currentUser(req);
    if (!user) return send(res, 401, { error: 'login required' });

    if (req.method === 'GET' && pathname === '/bookings') {
      return send(res, 200, [...store.bookings.values()].filter((b) => b.userId === user.id));
    }
    if (req.method === 'POST' && pathname === '/bookings') return createBooking(user, req, res);

    const m = pathname.match(/^\/bookings\/(\d+)$/);
    if (m && req.method === 'GET') return getBooking(user, Number(m[1]), res);
    if (m && req.method === 'PATCH') return updateBooking(user, Number(m[1]), req, res);

    return send(res, 404, { error: 'not found' });
  }

  const server = http.createServer((req, res) => {
    route(req, res).catch((err) => send(res, err.status || 500, { error: err.status ? err.message : 'server error' }));
  });
  server.store = store; // exposed for tests and the report script only
  return server;
}

module.exports = { createApp, TOKEN_TTL_SECONDS };
