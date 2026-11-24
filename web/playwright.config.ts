import { defineConfig, devices } from "@playwright/test";

// Smoke tests against a real `lift serve` over the repository's fixtures:
// one without sign-in, one with token auth. Build first with `make ui build`
// (or set LIFT_BIN to the binary).
const bin = process.env.LIFT_BIN ?? "../bin/lift";
const fixtures = "../testdata/graph";
export const token = "playwright-test-token-0123456789";

export default defineConfig({
  testDir: "e2e",
  timeout: 30_000,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? "github" : "list",
  use: { trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: `${bin} serve -f ${fixtures} --listen 127.0.0.1:18321`,
      url: "http://127.0.0.1:18321/readyz",
      reuseExistingServer: false,
    },
    {
      command: `${bin} serve -f ${fixtures} --listen 127.0.0.1:18322 --auth token`,
      url: "http://127.0.0.1:18322/readyz",
      env: { LIFT_AUTH_TOKEN: token },
      reuseExistingServer: false,
    },
  ],
});
