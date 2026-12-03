/**
 * Regenerates test/vectors/chrome-virtual-authenticator.json by running the demo page in
 * Chrome with a CDP virtual authenticator. Needs a Chrome/Chromium with ML-DSA WebAuthn support.
 *
 *   CHROME_PATH=/usr/bin/google-chrome npx tsx scripts/capture-chrome-vectors.ts
 */

import { writeFileSync } from 'node:fs';
import { serve } from '@hono/node-server';
import { chromium, type Page } from 'playwright-core';
import { createApp } from '../demo/app.js';

const port = 3917;
const origin = `http://localhost:${port}`;
const server = serve({ fetch: createApp({ rpId: 'localhost', origin }).fetch, port });

/** Click a button and record the server's challenge plus the browser's response JSON. */
async function ceremony(page: Page, button: string, kind: 'register' | 'login') {
  const [options, verify] = await Promise.all([
    page.waitForResponse(`**/${kind}/options`),
    page.waitForRequest(`**/${kind}/verify`),
    page.click(button),
  ]);
  await page.waitForResponse(`**/${kind}/verify`);
  return {
    challenge: (await options.json()).options.challenge as string,
    response: JSON.parse(verify.postData()!).response,
  };
}

const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome',
});
const out = { browser: browser.version(), origin, rpId: 'localhost', vectors: [] as unknown[] };

for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
  const page = await browser.newPage();
  await page.goto(origin);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  await page.check('#native');
  await page.fill('#username', `chrome-${alg}`);
  await page.selectOption('#alg', alg);
  const registration = await ceremony(page, '#register', 'register');
  const authentication = await ceremony(page, '#login', 'login');
  console.log(alg, (await page.textContent('#log'))?.trim().split('\n').join(' | '));
  out.vectors.push({ alg, registration, authentication });
  await page.close();
}

writeFileSync('test/vectors/chrome-virtual-authenticator.json', JSON.stringify(out, null, 2) + '\n');
await browser.close();
server.close();
