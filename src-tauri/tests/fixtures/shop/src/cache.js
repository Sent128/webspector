const { createClient } = require('redis');

const TTL_SECONDS = 30;
const client = createClient({ url: process.env.REDIS_URL });
client.on('error', (err) => {
  console.warn(`${new Date().toISOString()} WARN [shop] redis unavailable: ${err.message}`);
});
client.connect().catch(() => {});

async function cached(key, load) {
  if (client.isReady) {
    const hit = await client.get(key);
    if (hit) return JSON.parse(hit);
  }
  const value = await load();
  if (value && client.isReady) {
    await client.set(key, JSON.stringify(value), { EX: TTL_SECONDS });
  }
  return value;
}

module.exports = { cached };
