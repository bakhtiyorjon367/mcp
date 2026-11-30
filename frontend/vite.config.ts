import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Everything the backend serves. In dev, Vite (5173) forwards these to FastAPI (8000)
// so the app, the login page and the cookies all share one origin.
const BACKEND = 'http://localhost:8000';
const PROXIED = [
  '/api',
  '/login',
  '/logout',
  '/oauth',
  '/authorize',
  '/token',
  '/register',
  '/revoke',
  '/userinfo',
  '/.well-known',
  '/mcp',
  '/static',
];

export default defineConfig({
  base: '/',
  plugins: [react()],
  build: { outDir: 'dist' },
  server: {
    port: 5173,
    proxy: Object.fromEntries(PROXIED.map((prefix) => [prefix, { target: BACKEND }])),
  },
});
