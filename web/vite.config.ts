import { defineConfig, type Plugin } from "vitest/config";
import react from "@vitejs/plugin-react";

/** The sample's pictures are for the sample. Vite would write out every file that it has come across. */
function withoutSamples(): Plugin {
  let sample = false;
  return {
    name: "without-samples",
    apply: "build",
    configResolved({ env }) {
      sample = env.VITE_SAMPLE === "true";
    },
    generateBundle(_, bundle) {
      if (sample) return;
      for (const [name, file] of Object.entries(bundle)) {
        if (file.type === "asset" && file.originalFileNames.some((from) => from.includes("/data/sample/"))) delete bundle[name];
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), withoutSamples()],
  test: { environment: "jsdom", setupFiles: ["./src/test/clock.ts"] },
});
