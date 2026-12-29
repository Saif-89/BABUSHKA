import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 8611,
    proxy: {
      '/api': {
        target: process.env.VITE_PROXY_TARGET ?? 'http://127.0.0.1:8080',
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: 'dist',
    // Not "assets": /assets is a client-side route (asset inventory) and would
    // collide with static files under /assets/ when served by nginx.
    assetsDir: 'static',
    sourcemap: false,
    chunkSizeWarningLimit: 900,
  },
});
