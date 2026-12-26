import { existsSync } from "node:fs";
import { defineConfig, devices } from "@playwright/test";

const chrome = "/usr/bin/google-chrome";

export default defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  fullyParallel: false,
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
      "rm -rf /tmp/dnsku-e2e && cd .. && make build && ./bin/dnsku serve --dev --root /tmp/dnsku-e2e --listen 127.0.0.1:18090",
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
