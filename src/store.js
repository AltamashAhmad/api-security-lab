// In-memory demo data. Every call to createStore() gives fresh data, so tests
// never leak state into each other. Passwords are stored as scrypt hashes.
const crypto = require('node:crypto');

function hashPassword(password, salt = crypto.randomBytes(16)) {
  const hash = crypto.scryptSync(password, salt, 32);
  return { salt, hash };
}

function checkPassword(password, stored) {
  const hash = crypto.scryptSync(password, stored.salt, 32);
  return crypto.timingSafeEqual(hash, stored.hash);
}

// Demo accounts only. These passwords exist so the tests can log in.
const DEMO_USERS = [
  { id: 1, username: 'alice', password: 'alice-demo-pass', role: 'customer' },
  { id: 2, username: 'bob', password: 'bob-demo-pass', role: 'customer' },
  { id: 3, username: 'sara', password: 'sara-demo-pass', role: 'staff' },
];

function createStore() {
  const users = DEMO_USERS.map(({ password, ...u }) => ({ ...u, password: hashPassword(password) }));

  const bookings = new Map();
  for (let id = 1; id <= 6; id++) {
    bookings.set(id, {
      id,
      userId: id % 2 === 1 ? 1 : 2, // odd ids belong to alice, even ids to bob
      slot: `2026-12-${String(19 + id).padStart(2, '0')}T10:00`,
      guests: 2,
      note: '',
      price: 120,
      status: 'pending', // pending -> paid -> cancelled, changed only by the payment flow
    });
  }

  return {
    users,
    bookings,
    nextId: 7,
    findUser: (username) => users.find((u) => u.username === username),
    slotTaken: (slot) => [...bookings.values()].some((b) => b.slot === slot && b.status !== 'cancelled'),
  };
}

module.exports = { createStore, checkPassword, DEMO_USERS };
