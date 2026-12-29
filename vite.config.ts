import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  clearScreen: false,
  server: { port: 1420, strictPort: true, watch: { ignored: ["**/src-tauri/**"] } },
  // The bundle loads from disk, so one 650 kB file costs nothing to fetch.
  build: { target: "es2023", outDir: "dist", chunkSizeWarningLimit: 800 },
});
