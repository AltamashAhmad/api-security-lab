// Run the API: `node src/server.js` (all fixes on) or `FIXES=none node src/server.js` (vulnerable).
const { createApp } = require('./app');
const { ALL_FIXES } = require('./fixes');

const chosen = process.env.FIXES === 'none' ? [] : ALL_FIXES;
const port = Number(process.env.PORT || 3000);
const secret = process.env.TOKEN_SECRET || 'dev-only-secret';

createApp({ fixes: chosen, secret }).listen(port, () => {
  console.log(`booking API on http://localhost:${port} (fixes: ${chosen.join(', ') || 'none'})`);
});
