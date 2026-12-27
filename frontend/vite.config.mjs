import react from '@vitejs/plugin-react';
import { loadEnv } from 'vite';
import { defineConfig } from 'vitest/config';
import paidEntry from './paidEntry.js';

// Settings are REACT_APP_* variables, from the environment or .env files. They
// end up in the bundle, which everyone can read: never put a secret in them.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, import.meta.dirname, 'REACT_APP_');
  return {
    plugins: [react()],
    resolve: { alias: { 'paid-screens': paidEntry } },
    // Tests have a real process.env
    define: mode === 'test' ? {} : { 'process.env': JSON.stringify({ ...env, NODE_ENV: mode }) },
    build: {
      outDir: 'build',
      assetsDir: 'static',
      // Source maps would publish the source
      sourcemap: false,
    },
    test: {
      environment: 'jsdom',
      globals: true,
      include: ['src/**/*.test.{js,jsx}'],
      setupFiles: './src/setupTests.js',
      mockReset: true,
    },
    server: {
      port: 3000,
      proxy: {
        // To the API on port 80, or DEV_API_URL (scripts/light.sh). It gets the
        // host in the address bar, so tenant subdomains such as
        // alpha.localhost:3000 work in development
        '/api': {
          target: process.env.DEV_API_URL || 'http://localhost',
          ws: true,
          changeOrigin: false,
          configure: (proxy) => {
            proxy.on('proxyReq', (proxyReq, req) => {
              proxyReq.setHeader('Host', (req.headers.host || 'localhost').split(':')[0]);
            });
          },
        },
      },
    },
  };
});
