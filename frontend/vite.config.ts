import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import type { ProxyOptions } from "vite";

// The app calls /api/<service>/... and Vite forwards to the local ARTO services (Tessera 8001, Vestigia 8002,
// VerityFlux 8003). It adds no keys: a service sees only what the signed-in person sends.
function service(target: string, prefix: string): ProxyOptions {
  return {
    target,
    changeOrigin: true,
    // Another website open in the same browser has no business here.
    bypass: (req) => {
      const site = req.headers["sec-fetch-site"];
      return site && site !== "same-origin" && site !== "none" ? false : undefined;
    },
    rewrite: (p) => p.replace(new RegExp(`^${prefix}`), ""),
  };
}

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api/tessera": service(process.env.TESSERA_API_BASE || "http://localhost:8001", "/api/tessera"),
      "/api/vestigia": service(process.env.VESTIGIA_API_BASE || "http://localhost:8002", "/api/vestigia"),
      "/api/verityflux": service(process.env.VERITYFLUX_API_BASE || "http://localhost:8003", "/api/verityflux"),
    },
  },
});
