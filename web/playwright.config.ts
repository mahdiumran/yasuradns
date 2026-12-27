import { existsSync } from "node:fs";
import { defineConfig, devices } from "@playwright/test";

const chrome = "/usr/bin/google-chrome";

export default defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  fullyParallel: false,
  // The E2E server uses a shared SQLite DB; parallel specs would race draft revisions.
  workers: 1,
  retries: 0,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:18090",
    trace: "retain-on-failure",
    launchOptions: {
      ...(existsSync(chrome) ? { executablePath: chrome } : {}),
      args: ["--no-sandbox"],
    },
  },
  webServer: {
    command:
      "root=$(mktemp -d /tmp/yasuradns-e2e.XXXXXX) && trap 'rm -rf \"$root\"' EXIT && cd .. && make build && YASURADNS_DEV_ADMIN_PASSWORD=dev-test-admin-password ./bin/yasuradns serve --dev --root \"$root\" --listen 127.0.0.1:18090",
    url: "http://127.0.0.1:18090/login",
    reuseExistingServer: false,
    timeout: 120_000,
    stdout: "pipe",
    stderr: "pipe",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
});
