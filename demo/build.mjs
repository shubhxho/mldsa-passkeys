// Bundles the browser side of the demo (software authenticator + page logic).
import { build } from 'esbuild';

await build({
  entryPoints: [new URL('./client.ts', import.meta.url).pathname],
  outfile: new URL('./public/client.js', import.meta.url).pathname,
  bundle: true,
  format: 'esm',
  target: 'es2022',
  minify: true,
  logLevel: 'info',
});
