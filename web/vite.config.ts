/// <reference types="vitest/config" />
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

const daemon = process.env.IRRD_DAEMON ?? "http://127.0.0.1:18080";

const proxyApi = {
  target: daemon,
  changeOrigin: true,
  // Node's proxy holds response headers until the first body byte, and a quiet event stream may send none for 15 s.
  configure: (proxy: { on: (event: "proxyRes", f: (a: unknown, req: { url?: string }, res: { flushHeaders?: () => void }) => void) => void }) => {
    proxy.on("proxyRes", (_a, req, res) => {
      if (req.url?.endsWith("/events/stream")) setImmediate(() => res.flushHeaders?.());
    });
  },
};

export default defineConfig({
  base: "/",
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  build: { outDir: "dist", assetsDir: "assets", chunkSizeWarningLimit: 700 },
  server: {
    proxy: {
      "/api": proxyApi,
      "/graphql": { target: daemon, changeOrigin: true },
      "/metrics": { target: daemon, changeOrigin: true },
    },
  },
  test: { environment: "node", include: ["src/**/*.test.ts"] },
});
