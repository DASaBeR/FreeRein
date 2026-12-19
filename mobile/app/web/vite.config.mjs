import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';
import {fileURLToPath} from 'node:url';

const here = p => fileURLToPath(new URL(p, import.meta.url));

/**
 * Browser build of the FreeRein app (remote access plan 11): the Android app's screens through react-native-web, with
 * `*.web.ts(x)` platform files for storage, camera, biometrics and network. The Relay serves the output (dist/).
 */
export default defineConfig({
  root: here('.'),
  base: '/',
  publicDir: here('public'),
  plugins: [react()],
  resolve: {
    extensions: ['.web.tsx', '.web.ts', '.web.mjs', '.web.js', '.tsx', '.ts', '.mjs', '.js', '.json'],
    alias: [
      {find: /^react-native$/, replacement: 'react-native-web'},
      {find: /^@freerein\/connectivity$/, replacement: here('../../packages/connectivity/src/index.ts')},
    ],
    dedupe: ['react', 'react-dom', 'react-native-web'],
  },
  define: {
    __DEV__: 'false',
    global: 'globalThis',
  },
  build: {
    outDir: here('dist'),
    emptyOutDir: true,
    sourcemap: false,
    // Every asset is a separate, hashed file: no data: URIs, so the CSP can stay strict.
    assetsInlineLimit: 0,
    target: ['safari16', 'chrome110', 'firefox115'],
  },
  server: {fs: {allow: [here('../..')]}},
});
