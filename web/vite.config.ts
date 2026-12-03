// SPDX-License-Identifier: Apache-2.0

import path from 'node:path'
import tailwind from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The build is embedded in the Go binary. Nothing is loaded from elsewhere, and
// the server's Content-Security-Policy makes sure of it.
export default defineConfig({
  plugins: [react(), tailwind()],
  resolve: { alias: { '@': path.resolve(import.meta.dirname, 'src') } },
  build: { outDir: '../internal/ui/dist', emptyOutDir: true, assetsInlineLimit: 0, sourcemap: false, target: 'es2022' },
  server: { proxy: { '/api': { target: 'https://localhost:8443', secure: false } } },
})
