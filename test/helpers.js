// Starts an app on a free port and gives the tests a small client for it.
const { createApp } = require('../src/app');

async function startApp(options = {}) {
  const server = createApp(options);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;

  async function call(method, path, { token, body, rawToken } = {}) {
    const headers = { 'Content-Type': 'application/json' };
    if (token || rawToken) headers.Authorization = `Bearer ${token || rawToken}`;
    const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  }

  async function login(username, password = `${username}-demo-pass`) {
    const res = await call('POST', '/login', { body: { username, password } });
    return res.body.token;
  }

  const close = () => new Promise((r) => server.close(r));
  return { server, store: server.store, call, login, close };
}

module.exports = { startApp };
