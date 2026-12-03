/**
 * Demo relying party. In-memory everything; restart the process and users are gone.
 */

import { readFileSync } from 'node:fs';
import { Hono } from 'hono';
import {
  ML_DSA_ALGS,
  VerificationError,
  generateAuthenticationOptions,
  generateChallenge,
  generateRegistrationOptions,
  toBase64Url,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AlgorithmName,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
  type StoredCredential,
} from '../src/index.js';

export interface DemoConfig {
  rpId: string;
  origin: string;
}

interface User {
  id: Uint8Array;
  name: string;
  credentials: StoredCredential[];
}

export function createApp({ rpId, origin }: DemoConfig): Hono {
  const users = new Map<string, User>();
  const credentialOwner = new Map<string, User>();
  /** Pending ceremonies: flow id -> challenge (+ user for registration). Single use, 2 minute TTL. */
  const flows = new Map<
    string,
    {
      challenge: string;
      user?: User;
      algorithms?: AlgorithmName[];
      expires: number;
    }
  >();

  function takeFlow(id: unknown) {
    if (typeof id !== 'string') return undefined;
    const f = flows.get(id);
    flows.delete(id);
    return f && f.expires > Date.now() ? f : undefined;
  }

  function newFlow(data: { challenge: string; user?: User; algorithms?: AlgorithmName[] }) {
    const id = generateChallenge(16);
    flows.set(id, { ...data, expires: Date.now() + 120_000 });
    return id;
  }

  const app = new Hono();

  app.get('/', (c) => c.html(readFileSync(new URL('./public/index.html', import.meta.url), 'utf8')));
  app.get('/client.js', (c) =>
    c.body(readFileSync(new URL('./public/client.js', import.meta.url)), 200, {
      'content-type': 'text/javascript; charset=utf-8',
    }),
  );

  app.post('/register/options', async (c) => {
    const { username, alg } = await c.req.json<{
      username?: string;
      alg?: string;
    }>();
    const name = username?.trim();
    if (!name) return c.json({ error: 'username required' }, 400);
    const algorithms: AlgorithmName[] = ML_DSA_ALGS.includes(alg as never)
      ? [alg as AlgorithmName]
      : [...ML_DSA_ALGS];
    const user = users.get(name) ?? {
      id: crypto.getRandomValues(new Uint8Array(16)),
      name,
      credentials: [],
    };
    const options = generateRegistrationOptions({
      rpId: rpId,
      rpName: 'ML-DSA passkeys demo',
      userId: user.id,
      userName: name,
      algorithms,
      excludeCredentialIds: user.credentials.map((cr) => cr.id),
    });
    return c.json({
      flowId: newFlow({ challenge: options.challenge, user, algorithms }),
      options,
    });
  });

  app.post('/register/verify', async (c) => {
    const body = await c.req.json<{
      flowId: string;
      response: RegistrationResponseJSON;
    }>();
    const flow = takeFlow(body.flowId);
    if (!flow?.user) return c.json({ error: 'unknown or expired flow' }, 400);
    try {
      const { credential } = verifyRegistrationResponse({
        response: body.response,
        expectedChallenge: flow.challenge,
        expectedOrigin: origin,
        expectedRpId: rpId,
        allowedAlgorithms: flow.algorithms,
      });
      flow.user.credentials.push(credential);
      users.set(flow.user.name, flow.user);
      credentialOwner.set(credential.id, flow.user);
      return c.json({
        ok: true,
        alg: credential.alg,
        credentialId: credential.id,
        publicKeyBytes: credential.publicKey.length,
      });
    } catch (e) {
      return c.json(
        {
          error: e instanceof VerificationError ? `${e.code}: ${e.message}` : 'bad request',
        },
        400,
      );
    }
  });

  app.post('/login/options', (c) => {
    // Discoverable-credential flow: no username, the authenticator offers what it has.
    const options = generateAuthenticationOptions({ rpId: rpId });
    return c.json({
      flowId: newFlow({ challenge: options.challenge }),
      options,
    });
  });

  app.post('/login/verify', async (c) => {
    const body = await c.req.json<{
      flowId: string;
      response: AuthenticationResponseJSON;
    }>();
    const flow = takeFlow(body.flowId);
    if (!flow) return c.json({ error: 'unknown or expired flow' }, 400);
    const user = credentialOwner.get(body.response?.rawId);
    const credential = user?.credentials.find((cr) => cr.id === body.response.rawId);
    if (!user || !credential) return c.json({ error: 'unknown credential' }, 400);
    try {
      const result = verifyAuthenticationResponse({
        response: body.response,
        credential,
        expectedChallenge: flow.challenge,
        expectedOrigin: origin,
        expectedRpId: rpId,
        expectedUserHandle: toBase64Url(user.id),
      });
      credential.signCount = result.newSignCount;
      return c.json({
        ok: true,
        username: user.name,
        alg: credential.alg,
        signCount: result.newSignCount,
      });
    } catch (e) {
      return c.json(
        {
          error: e instanceof VerificationError ? `${e.code}: ${e.message}` : 'bad request',
        },
        400,
      );
    }
  });

  return app;
}
