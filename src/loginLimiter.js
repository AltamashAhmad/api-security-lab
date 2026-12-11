// Counts failed logins per key in a fixed window. In-memory, so it covers one process;
// several API instances would keep these counters in Redis instead (INCR + EXPIRE).
function createLoginLimiter({ maxFailures, windowMs, maxKeys = 10_000 }) {
  const failures = new Map(); // key -> { count, windowStart }

  function current(key, nowMs) {
    const entry = failures.get(key);
    if (entry && nowMs - entry.windowStart >= windowMs) {
      failures.delete(key);
      return null;
    }
    return entry || null;
  }

  return {
    // Seconds until this key may try again, or 0 when it is allowed now.
    blockedFor(key, nowMs) {
      const entry = current(key, nowMs);
      if (!entry || entry.count < maxFailures) return 0;
      return Math.ceil((entry.windowStart + windowMs - nowMs) / 1000);
    },
    recordFailure(key, nowMs) {
      const entry = current(key, nowMs);
      if (entry) entry.count += 1;
      else {
        if (failures.size >= maxKeys) failures.delete(failures.keys().next().value); // drop the oldest key
        failures.set(key, { count: 1, windowStart: nowMs });
      }
    },
    reset(key) {
      failures.delete(key);
    },
  };
}

module.exports = { createLoginLimiter };
