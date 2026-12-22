import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const target = process.env.ORDONNANZ_API_TARGET ?? "http://127.0.0.1:8787";

const proxy = {
  "/api": { target, changeOrigin: true },
  "/healthz": { target, changeOrigin: true },
  "/sub": { target, changeOrigin: true },
};

export default defineConfig({
  plugins: [react()],
  server: { proxy },
  preview: { proxy },
});
