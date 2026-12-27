import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";

// During development (`npm run dev`) the API is served by a locally running
// fileport admin listener, see "Development" in the README. The proxy
// presents requests under the backend's own origin, because the server
// rejects state-changing requests from any other origin (CSRF protection).
const target = process.env.FILEPORT_ADMIN ?? "http://localhost:8081";
const backend = { target, headers: { origin: target } };

export default defineConfig({
  plugins: [svelte()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": backend,
      "/auth": backend,
    },
  },
});
