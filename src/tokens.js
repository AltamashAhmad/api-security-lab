// Signed login tokens in the JWT format (header.payload.signature, HS256).
// Written by hand with node:crypto so every check is visible.
const crypto = require('node:crypto');

const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');

function decode(part) {
  try {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function hmac(data, secret) {
  return crypto.createHmac('sha256', secret).update(data).digest('base64url');
}

function sign(payload, secret) {
  const header = encode({ alg: 'HS256', typ: 'JWT' });
  const body = encode(payload);
  return `${header}.${body}.${hmac(`${header}.${body}`, secret)}`;
}

// VULNERABLE: trusts the algorithm named in the token's own header, so a token
// with {"alg":"none"} and no signature is accepted. It also never reads `exp`,
// so a stolen token works forever.
function verifyUnsafe(token, secret) {
  const [h, b, s = ''] = String(token).split('.');
  const header = decode(h);
  const payload = decode(b);
  if (!header || !payload) return null;
  if (header.alg === 'none') return payload;
  return s === hmac(`${h}.${b}`, secret) ? payload : null;
}

// FIXED: the server decides the algorithm (HS256 only), the signature is compared in
// constant time, and the token must carry an `exp` that is still in the future.
function verify(token, secret, nowMs = Date.now()) {
  const parts = String(token).split('.');
  if (parts.length !== 3) return null;
  const [h, b, s] = parts;
  const header = decode(h);
  if (!header || header.alg !== 'HS256') return null;
  const expected = Buffer.from(hmac(`${h}.${b}`, secret));
  const given = Buffer.from(s);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  const payload = decode(b);
  if (!payload || typeof payload.exp !== 'number' || payload.exp * 1000 <= nowMs) return null;
  return payload;
}

module.exports = { sign, verify, verifyUnsafe, decode, hmac, encode };
