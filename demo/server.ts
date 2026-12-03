// npm run demo  ->  http://localhost:3000
import { serve } from '@hono/node-server';
import { createApp } from './app.js';

const port = Number(process.env.PORT ?? 3000);
const rpId = process.env.RP_ID ?? 'localhost';
const origin = process.env.ORIGIN ?? `http://localhost:${port}`;

serve({ fetch: createApp({ rpId, origin }).fetch, port }, () => {
  console.log(`demo relying party on ${origin} (rpId ${rpId})`);
});
