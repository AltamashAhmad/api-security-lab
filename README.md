# api-security-lab

A small booking API with five deliberate security flaws from the
[OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).
Each flaw has an attack script that proves it, and a fix that blocks it.
The API can run with any set of fixes switched on, so the same attack runs before and after each fix.

Plain Node.js (`node:http`, `node:crypto`, `node:test`), no dependencies, so every security
decision is visible in a few hundred lines.

## Results

From `npm run report` (full table: [results/REPORT.md](results/REPORT.md)):

| Attack | OWASP API Top 10 | No fixes | With its fix |
|---|---|---|---|
| Bob reads and edits Alice's booking by changing the id | API1 BOLA | 200 / 200 | 404 / 404 |
| Forged staff token with `alg: none`, no signature | API2 Broken Authentication | 200 | 401 |
| Token used 16 min after login (lifetime 15 min) | API2 Broken Authentication | 200 | 401 |
| `PATCH {status:"paid", price:0}` on own booking | API3 Property Level Authorization | stored as paid, price 0 | 400, unchanged |
| 20 parallel requests for one slot | API6 Business Flows (race, CWE-362) | 20 bookings | 1 booking |
| 30 wrong passwords, then the right one | API4 Resource Consumption | 30 × 401, then 200 | 5 × 401, 25 × 429, then 429 |

## The flaws and the fixes

| Fix name | Flaw | Fix | Where |
|---|---|---|---|
| `bola` | Any logged-in user could read or edit any booking id. | One ownership check (`findBookingFor`) used by every booking-id route. Other people's bookings return the same 404 as missing ones, so ids can't be probed. | `src/app.js` |
| `token` | The verifier trusted the token's own `alg` header (`none` skipped the signature) and never checked `exp`. | Server decides the algorithm (HS256 only), constant-time signature compare, `exp` required and enforced. | `src/tokens.js` |
| `massAssignment` | `PATCH` copied the whole request body onto the booking, including `status` and `price`. | Allowlist of editable fields (`note`, `guests`) with value checks; anything else is a 400 that names the field. | `src/app.js` |
| `race` | Booking checked the slot, waited on a payment call, then inserted. Requests arriving during the wait all passed the check. | The slot is claimed before the first `await`, so only one request can hold it. In Postgres the same job is done by a unique index or `SELECT ... FOR UPDATE`. | `src/app.js` |
| `loginRateLimit` | Unlimited password guesses. | 5 failed logins per username and client address per 15 minutes, then 429 with `Retry-After`. Checked before the scrypt hash, so blocked guesses cost no CPU. | `src/loginLimiter.js` |

### Trade-offs I chose on purpose

- **404 instead of 403** for other users' bookings: a 403 confirms the id exists.
- **The rate limit is keyed on username and address**, not username alone. Keying on username alone lets anyone lock a real customer out by failing logins in their name; keying on address alone lets one attacker rotate through many usernames. The limiter is in memory, so it covers one process; several instances would keep the counters in Redis.
- **Rejecting unknown fields instead of silently dropping them**, so a client bug shows up as a clear 400.

## Run it

Node 20 or newer.

```bash
npm test                  # 26 tests: normal use, each exploit before and after its fix
npm run report            # regenerate results/REPORT.md
npm start                 # API on :3000 with all fixes
npm run start:vulnerable  # API on :3000 with no fixes, for trying the attacks by hand
```

Demo logins (demo data only): `alice` / `alice-demo-pass`, `bob` / `bob-demo-pass` (customers),
`sara` / `sara-demo-pass` (staff).

```bash
curl -s localhost:3000/login -d '{"username":"bob","password":"bob-demo-pass"}'
curl -s localhost:3000/bookings/1 -H "Authorization: Bearer <token>"
```

## Layout

```
src/app.js            routes; each fix is switched on by name
src/tokens.js         HS256 tokens: sign, verifyUnsafe (flawed), verify (fixed)
src/loginLimiter.js   fixed-window failed-login counter
src/store.js          in-memory demo data, scrypt password hashes
attacks/attacks.js    the six attack scripts
attacks/report.js     runs every attack with no fixes, its own fix, and all fixes
test/                 node:test suites
```

Built in December 2026 as a hands-on API security practice project.
