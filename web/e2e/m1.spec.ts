import { expect, test } from "@playwright/test";

test("lamanlabuh apply flow", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Nama pengguna").fill("admin");
  await page.getByLabel("Kata sandi").fill("admin");
  await page.getByRole("button", { name: "Masuk" }).click();
  await page.getByRole("link", { name: "Lamanlabuh" }).click();
  await page.getByRole("button", { name: "Tambah IP" }).click();
  await page.getByLabel("Alamat IP").fill("10.10.10.10");
  await page.getByRole("button", { name: "Simpan" }).click();
  await expect(page.getByTestId("pending-count")).toHaveText("1");
  await page.getByRole("button", { name: "Lihat diff" }).click();
  await expect(page.getByText('+local-data: "blacklist. 60 IN A 10.10.10.10"')).toBeVisible();
  await page.getByRole("button", { name: "Terapkan" }).click();
  await expect(page.getByTestId("job-status")).toHaveText("Berhasil", { timeout: 15000 });
  await page.getByRole("link", { name: "Riwayat konfigurasi" }).click();
  await expect(page.getByTestId("version-row")).toHaveCount(1);
});
