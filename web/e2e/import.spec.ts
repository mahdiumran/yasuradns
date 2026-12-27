import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { expect, test } from "@playwright/test";

// Own server and dev root: importing rewrites the draft the other specs rely on.
const BASE = "http://127.0.0.1:18093";
test.use({ baseURL: BASE });

let root = "";
let server: ChildProcess;

function seed(path: string, body: string) {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), body);
}

test.beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "yasuradns-e2e-import."));
  seed("var/www/manage/whitelist.db", "allowed.example\nboth.example\n");
  seed("var/www/manage/blacklist.local.db", "blocked.example\nboth.example\n");
  seed("var/www/manage/clients.ip", "192.0.2.0/24\n");
  seed("var/www/manage/.htpasswd", "legacyop:$apr1$abcdefgh$0123456789abcdefghijkl\n");
  seed("etc/unbound/unbound.conf", "server:\n    interface: 0.0.0.0\n    harden-glue: yes\n    cookie-secret: \"000102030405060708090a0b0c0d0e0f\"\n");
  // bin/yasuradns was just built by the webServer command in playwright.config.ts.
  server = spawn("./bin/yasuradns", ["serve", "--dev", "--root", root, "--listen", "127.0.0.1:18093"], {
    cwd: "..",
    env: { ...process.env, YASURADNS_DEV_ADMIN_PASSWORD: "dev-test-admin-password" },
    stdio: "inherit",
  });
  await expect.poll(() => fetch(`${BASE}/api/health`).then((r) => r.status, () => 0)).toBe(200);
});

test.afterAll(() => {
  server?.kill();
  if (root) rmSync(root, { recursive: true, force: true });
});

test("first run: scan, review, draft, then backup and apply", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Nama pengguna").fill("admin");
  await page.getByLabel("Kata sandi").fill("dev-test-admin-password");
  await page.getByRole("button", { name: "Masuk" }).click();
  await page.getByRole("link", { name: "Impor" }).click();

  await expect(page.getByTestId("import-counts")).toContainText("Whitelist:");
  await expect(page.getByRole("table", { name: "Laporan per file" })).toContainText("whitelist.db");
  await page.getByRole("button", { name: "Berikutnya" }).click();
  await expect(page.getByTestId("import-conflicts")).toContainText("both.example");
  await expect(page.getByTestId("import-roles")).toContainText("legacyop");
  await page.getByRole("button", { name: "Berikutnya" }).click();
  await expect(page.getByTestId("import-snippet")).toContainText("[disembunyikan]");
  await expect(page.getByTestId("import-snippet")).not.toContainText("000102030405");
  await expect(page.getByTestId("import-stripped")).toContainText("harden-glue");
  await page.getByRole("button", { name: "Berikutnya" }).click();

  await expect(page.getByRole("button", { name: "Jalankan migrasi" })).toBeDisabled();
  await page.getByRole("button", { name: "Buat draft" }).click();
  await expect(page.getByTestId("job-status")).toHaveText("Berhasil", { timeout: 60_000 });
  await page.getByRole("button", { name: "Tutup" }).last().click();
  await expect(page.getByTestId("import-status")).toContainText("Draft revisi");

  await page.getByLabel(/buat cadangan sebelum migrasi/).check();
  await page.getByLabel(/Langsung terapkan/).check();
  await page.getByRole("button", { name: "Jalankan migrasi" }).click();
  await expect(page.getByTestId("job-status")).toHaveText("Berhasil", { timeout: 60_000 });
  await page.getByRole("button", { name: "Tutup" }).last().click();
  await expect(page.getByTestId("import-status")).toContainText("diterapkan");
  const backup = await page.getByTestId("import-backup-path").innerText();
  expect(backup.startsWith(root)).toBe(true);
  expect(existsSync(backup)).toBe(true);
  await expect(page.getByTestId("import-rollback")).toContainText("Rollback");
});
