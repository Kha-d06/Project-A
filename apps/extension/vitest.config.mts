import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

export default defineConfig({
  // The shared vault code imports libsodium: use this package's copy (see scripts/build.mjs).
  resolve: { alias: { "libsodium-wrappers-sumo": fileURLToPath(new URL("node_modules/libsodium-wrappers-sumo", import.meta.url)) } },
  test: { environment: "jsdom", globals: true, setupFiles: ["./test/chrome-fake.ts"], include: ["test/**/*.test.ts"] },
});
