import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Allow overriding backend targets via env. Useful for local development vs Docker.
const api1Target = process.env.API1_TARGET || process.env.VITE_API1_TARGET || 'http://localhost:8001'
const api2Target = process.env.API2_TARGET || process.env.VITE_API2_TARGET || 'http://localhost:8002'
const devPort = process.env.PORT ? Number(process.env.PORT) : 3000

export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: devPort,
    proxy: {
      '/api1': {
        target: api1Target,
        changeOrigin: true,
        rewrite: path => path.replace(/^\/api1/, '')
      },
      '/api2': {
        target: api2Target,
        changeOrigin: true,
        rewrite: path => path.replace(/^\/api2/, '')
      }
    }
  }
})
