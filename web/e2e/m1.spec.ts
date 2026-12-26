import { expect, test } from "@playwright/test";

test("lamanlabuh apply flow", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Nama pengguna").fill("admin");
  await page.getByLabel("Kata sandi").fill("dev-test-admin-password");
  await page.getByRole("button", { name: "Masuk" }).click();
  await page.getByRole("link", { name: "Lamanlabuh" }).click();
  await page.getByRole("button", { name: "Tambah IP" }).click();
  await page.getByLabel("Alamat IP").fill("10.10.10.10");
  await page.getByRole("button", { name: "Simpan" }).click();
  await expect(page.getByTestId("pending-count")).not.toHaveText("0"); // fresh server: all rendered files are pending, not just one
  // Save only writes the draft; review and apply happen on Maintenance.
  await page.getByRole("link", { name: "Tinjau & terapkan" }).click();
  await expect(page.getByText('+local-data: "blacklist. 60 IN A 10.10.10.10"')).toBeVisible();
  await page.getByRole("button", { name: "Terapkan perubahan" }).click();
  await page.getByRole("dialog", { name: "Terapkan perubahan" }).getByRole("button", { name: "Terapkan", exact: true }).click();
  await expect(page.getByTestId("job-status")).toHaveText("Berhasil", { timeout: 15000 });
  await page.getByRole("link", { name: "Riwayat konfigurasi" }).click();
  await expect(page.getByTestId("version-row")).toHaveCount(1);
});

test("collapsed sidebar centers the logo and phone menu links Maintenance", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Nama pengguna").fill("admin");
  await page.getByLabel("Kata sandi").fill("dev-test-admin-password");
  await page.getByRole("button", { name: "Masuk" }).click();
  await page.getByRole("button", { name: "Ciutkan navigasi" }).click();
  const center = async (selector: string) => {
    const box = await page.locator(selector).first().boundingBox();
    return box!.x + box!.width / 2;
  };
  await expect.poll(async () => Math.abs((await center(".brand-mark")) - (await center(".app-sidebar .nav-item")))).toBeLessThanOrEqual(1);

  await page.setViewportSize({ width: 390, height: 844 });
  const bottom = page.getByRole("navigation", { name: "Navigasi bawah" });
  await bottom.getByRole("link", { name: "Maintenance" }).click();
  await expect(page).toHaveURL(/\/maintenance$/);
  await expect(bottom.locator(".active")).toHaveText("Maintenance");
  await page.locator(".mobile-menu-btn").click();
  await page.getByRole("button", { name: "Tutup navigasi" }).click();
  await expect(page.locator(".app-sidebar")).not.toHaveClass(/mobile-open/);
});
