import { defineConfig, type ProxyOptions } from 'vite';
import react from '@vitejs/plugin-react';
import { createSandboxProxy } from './sandboxProxy';

export { createSandboxProxy };

export default defineConfig(({ command }) => {
  const proxy = command === 'serve'
    ? (createSandboxProxy() as Record<string, ProxyOptions> | undefined)
    : undefined;
  return {
    plugins: [react()],
    define: { 'import.meta.env.PANO_SANDBOX_BRIDGE': JSON.stringify(!!proxy) },
    server: {
      proxy,
      cors: false,
      host: '127.0.0.1',
      port: 5173,
      strictPort: true,
      headers: {
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'X-Frame-Options': 'DENY',
      },
    },
    preview: {
      proxy: {},
      host: '127.0.0.1',
      port: 4173,
      strictPort: true,
      headers: {
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
      },
    },
    build: {
      target: 'es2022',
      sourcemap: false,
      rollupOptions: {
        output: {
          manualChunks: {
            a2ui: ['@a2ui/react', '@a2ui/web_core', 'zod'],
          },
        },
      },
    },
  };
});
