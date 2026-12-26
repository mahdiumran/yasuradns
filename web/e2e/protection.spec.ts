import { expect, test } from "@playwright/test";

test("protection drafts and whitelist precedence in Trust lookup", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Nama pengguna").fill("admin");
  await page.getByLabel("Kata sandi").fill("dev-test-admin-password");
  await page.getByRole("button", { name: "Masuk" }).click();

  const domain = "e2e-protection.example.test";
  const url = "https://e2e-protection.example.test/path";

  await page.getByRole("link", { name: "Whitelist" }).click();
  const whitelistTable = page.getByRole("table", { name: "Daftar whitelist" });
  await expect(page.getByLabel("Domain baru")).toBeEnabled();
  await page.getByLabel("Domain baru").fill(domain);
  await page.getByRole("button", { name: "Tambah domain" }).click();
  await expect(whitelistTable.getByRole("row").filter({ hasText: domain })).toBeVisible();

  await page.getByRole("link", { name: "Blacklist" }).click();
  const blacklistTable = page.getByRole("table", { name: "Daftar blacklist lokal" });
  await expect(page.getByLabel("Domain atau URL baru")).toBeEnabled();
  await page.getByLabel("Domain atau URL baru").fill(domain);
  await page.getByRole("button", { name: "Tambah", exact: true }).click();
  const conflictRow = blacklistTable.getByRole("row").filter({ hasText: domain });
  await expect(conflictRow).toBeVisible();
  await expect(conflictRow.getByTestId("conflict-badge")).toContainText("Bertabrakan dengan whitelist");

  await page.getByLabel("Domain atau URL baru").fill(url);
  await page.getByRole("button", { name: "Tambah", exact: true }).click();
  const urlRow = blacklistTable.getByRole("row").filter({ hasText: url });
  await expect(urlRow).toBeVisible();
  await expect(urlRow).toContainText("URL");

  await page.getByRole("link", { name: "DB Trust+" }).click();
  await page.getByLabel("Domain untuk lookup").fill(`sub.${domain}`);
  await page.getByRole("button", { name: "Periksa" }).click();
  const verdict = page.getByTestId("trust-verdict");
  await expect(verdict).toBeVisible();
  await expect(verdict).toContainText("Diizinkan oleh whitelist");
  await expect(verdict.getByRole("list", { name: "Rantai precedence" })).toContainText("Whitelist");
});
