import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Built into the Go package that embeds it. public/.gitkeep is copied
// along, so the emptied directory keeps its placeholder.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../internal/server/ui/dist",
    emptyOutDir: true,
    chunkSizeWarningLimit: 1500,
  },
  server: {
    // `npm run dev` against `lift serve` on its default address.
    proxy: {
      "/api": "http://127.0.0.1:8080",
      "/auth": "http://127.0.0.1:8080",
    },
  },
});
