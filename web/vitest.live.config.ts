import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The app on a real server, which internal/api/pagetest starts, and runs this with. It isn't among the page's other tests.
export default defineConfig({
  plugins: [react()],
  test: { environment: "jsdom", include: ["src/**/*.live.tsx"] },
});
