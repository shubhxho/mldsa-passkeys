// Browser side of the demo. Uses the software authenticator by default; tick the box to use
// the browser's own WebAuthn instead (only works where the browser supports ML-DSA).

import {
  SoftwareAuthenticator,
  type AuthenticationResponseJSON,
  type ExportedCredential,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '../src/index.js';

const STORE = 'mldsa-demo-credentials';
const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const log = (msg: string) => {
  $('log').textContent = `${new Date().toLocaleTimeString()}  ${msg}\n` + $('log').textContent;
};

// Demo only: seeds sit in localStorage in the clear.
const soft = new SoftwareAuthenticator();
soft.importCredentials(JSON.parse(localStorage.getItem(STORE) ?? '[]') as ExportedCredential[]);
const save = () => localStorage.setItem(STORE, JSON.stringify(soft.exportCredentials()));

const useBrowser = () => $<HTMLInputElement>('native').checked;

// PublicKeyCredential JSON helpers are WebAuthn L3; not every browser has them.
type PKC = typeof PublicKeyCredential & {
  parseCreationOptionsFromJSON?: (o: unknown) => PublicKeyCredentialCreationOptions;
  parseRequestOptionsFromJSON?: (o: unknown) => PublicKeyCredentialRequestOptions;
};

async function create(options: PublicKeyCredentialCreationOptionsJSON): Promise<RegistrationResponseJSON> {
  if (!useBrowser()) {
    const r = soft.createCredential(options, location.origin);
    save();
    return r;
  }
  const pkc = PublicKeyCredential as PKC;
  if (!pkc.parseCreationOptionsFromJSON) throw new Error('this browser lacks WebAuthn JSON helpers');
  const cred = (await navigator.credentials.create({
    publicKey: pkc.parseCreationOptionsFromJSON(options),
  })) as PublicKeyCredential;
  return cred.toJSON() as unknown as RegistrationResponseJSON;
}

async function get(options: PublicKeyCredentialRequestOptionsJSON): Promise<AuthenticationResponseJSON> {
  if (!useBrowser()) {
    const r = soft.getAssertion(options, location.origin);
    save();
    return r;
  }
  const pkc = PublicKeyCredential as PKC;
  if (!pkc.parseRequestOptionsFromJSON) throw new Error('this browser lacks WebAuthn JSON helpers');
  const cred = (await navigator.credentials.get({
    publicKey: pkc.parseRequestOptionsFromJSON(options),
  })) as PublicKeyCredential;
  return cred.toJSON() as unknown as AuthenticationResponseJSON;
}

async function post<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const json = (await res.json()) as T & { error?: string };
  if (!res.ok) throw new Error(json.error ?? res.statusText);
  return json;
}

$('register').addEventListener('click', async () => {
  try {
    const username = $<HTMLInputElement>('username').value;
    const alg = $<HTMLSelectElement>('alg').value;
    const { flowId, options } = await post<{
      flowId: string;
      options: PublicKeyCredentialCreationOptionsJSON;
    }>('/register/options', { username, alg });
    const t0 = performance.now();
    const response = await create(options);
    const ms = (performance.now() - t0).toFixed(0);
    const r = await post<{ alg: string; publicKeyBytes: number }>('/register/verify', { flowId, response });
    log(
      `registered ${username} with ${r.alg} (COSE key ${r.publicKeyBytes} bytes, authenticator took ${ms} ms)`,
    );
  } catch (e) {
    log(`register failed: ${(e as Error).message}`);
  }
});

$('login').addEventListener('click', async () => {
  try {
    const { flowId, options } = await post<{
      flowId: string;
      options: PublicKeyCredentialRequestOptionsJSON;
    }>('/login/options', {});
    const response = await get(options);
    const sigBytes = atob(response.response.signature.replace(/-/g, '+').replace(/_/g, '/')).length;
    const r = await post<{ username: string; alg: string; signCount: number }>('/login/verify', {
      flowId,
      response,
    });
    log(`signed in as ${r.username} with ${r.alg} (signature ${sigBytes} bytes, signCount ${r.signCount})`);
  } catch (e) {
    log(`sign-in failed: ${(e as Error).message}`);
  }
});

$('forget').addEventListener('click', () => {
  localStorage.removeItem(STORE);
  location.reload();
});
