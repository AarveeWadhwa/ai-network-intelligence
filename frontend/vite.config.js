import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dashboard never calls the backends cross-origin: dev proxy (and nginx in production) forward
//   /agent-api   -> DevSecOps agent service   (port 8001)
//   /monitor-api -> network-monitoring backend (port 8000)
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/agent-api": { target: "http://localhost:8001", changeOrigin: true, rewrite: (p) => p.replace(/^\/agent-api/, "") },
      "/monitor-api": { target: "http://localhost:8000", changeOrigin: true, rewrite: (p) => p.replace(/^\/monitor-api/, "") },
    },
  },
});
