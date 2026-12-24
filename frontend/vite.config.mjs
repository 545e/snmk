import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [tailwindcss()],
  publicDir: false,
  build: {
    target: "es2022",
    outDir: "../web/static",
    emptyOutDir: false,
    lib: {
      entry: "src/integration-dashboard.ts",
      formats: ["es"],
      fileName: () => "integration-dashboard.js"
    },
    rollupOptions: {
      output: { banner: "/*! Built from frontend/src with Vite. See integration-licenses.txt */" }
    }
  }
});
