import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// The dashboard never calls the backends cross-origin: dev proxy (and nginx in production) forward
//   /agent-api   -> DevSecOps agent service   (port 8001)
//   /monitor-api -> network-monitoring backend (port 8000)
export default defineConfig(({ mode }) => {
  const env = { ...loadEnv(mode, process.cwd(), ""), ...process.env };
  const monitorTarget = env.VITE_MONITOR_TARGET || "http://localhost:8002";
  const agentTarget = env.VITE_AGENT_TARGET || "http://127.0.0.1:8001";
  return {
    plugins: [react()],
    server: {
      host: "127.0.0.1",
      port: 5173,
      strictPort: true,
      proxy: {
        "/agent-api": { target: agentTarget, changeOrigin: true, rewrite: (p) => p.replace(/^\/agent-api/, "") },
        "/monitor-api": { target: monitorTarget, changeOrigin: true, rewrite: (p) => p.replace(/^\/monitor-api/, "") },
      },
    },
  };
});
