import { describe, expect, it } from 'vitest';
import { createApp } from '../demo/app.js';
import { SoftwareAuthenticator } from '../src/index.js';

const origin = 'http://localhost:3000';

describe('demo relying party', () => {
  it('registers and signs in end to end over HTTP', async () => {
    const app = createApp({ rpId: 'localhost', origin });
    const auth = new SoftwareAuthenticator();
    const post = async (path: string, body: unknown) => {
      const res = await app.request(path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      return { status: res.status, json: (await res.json()) as Record<string, unknown> };
    };

    const reg = await post('/register/options', { username: 'alice', alg: 'ML-DSA-87' });
    const regResponse = auth.createCredential(reg.json.options as never, origin);
    const regDone = await post('/register/verify', { flowId: reg.json.flowId, response: regResponse });
    expect(regDone).toMatchObject({ status: 200, json: { ok: true, alg: 'ML-DSA-87' } });

    // A flow id is single use.
    const replay = await post('/register/verify', { flowId: reg.json.flowId, response: regResponse });
    expect(replay.status).toBe(400);

    for (const expected of [1, 2]) {
      const login = await post('/login/options', {});
      const assertion = auth.getAssertion(login.json.options as never, origin);
      const done = await post('/login/verify', { flowId: login.json.flowId, response: assertion });
      expect(done).toMatchObject({ status: 200, json: { username: 'alice', signCount: expected } });
    }
  });
});
