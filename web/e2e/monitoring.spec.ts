import { expect, test, type Page } from "@playwright/test";

const ADMIN = { username: "admin", password: "dev-test-admin-password" };

async function login(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Nama pengguna").fill(ADMIN.username);
  await page.getByLabel("Kata sandi").fill(ADMIN.password);
  await page.getByRole("button", { name: "Masuk" }).click();
  await expect(page.getByLabel("Menu pengguna")).toBeVisible();
}

// History may be empty right after boot (first sampler minute is a baseline), so each
// assertion accepts either real data or the honest empty state.
test("dashboard shows stat cards, never a fake zero", async ({ page }) => {
  await login(page);
  for (const id of ["card-unbound", "card-qps", "card-blocked", "card-resources"]) await expect(page.getByTestId(id)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Query 24 jam terakhir" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "CPU dan memori 24 jam terakhir" })).toBeVisible();
  await expect(page.getByTestId("card-qps")).toContainText(/QPS|tidak tersedia/);
  const [res, stats] = await Promise.all(["card-resources", "card-stats-preview"].map((id) => page.getByTestId(id).boundingBox()));
  expect([stats!.width, stats!.height]).toEqual([res!.width, res!.height]);
});

test("statistik: ranges, charts or empty state, export, reset confirmation", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Statistik" }).first().click();
  await expect(page.getByRole("heading", { name: "Statistik", exact: true })).toBeVisible();
  await expect(page.getByTestId("live-stats")).toBeVisible();
  for (const r of ["1 jam", "7 hari", "30 hari", "1 tahun", "24 jam"]) {
    await page.getByRole("button", { name: r, exact: true }).click();
    await expect(page.getByRole("button", { name: r, exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByTestId("total-queries").or(page.getByTestId("empty-range"))).toBeVisible();
  }
  await expect(page.getByRole("heading", { name: "Klien live" })).toBeVisible();

  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Ekspor CSV" }).click()]);
  expect(download.suggestedFilename()).toMatch(/\.csv$/);

  await page.getByRole("button", { name: "Reset statistik" }).click();
  const go = page.getByRole("dialog").getByRole("button", { name: "Reset statistik" });
  await expect(go).toBeDisabled();
  await page.getByLabel("Ketik RESET STATISTIK untuk konfirmasi").fill("RESET STATISTIK");
  await expect(go).toBeEnabled();
  await page.getByRole("switch", { name: "Hapus juga riwayat grafik" }).click();
  await go.click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.getByText("Statistik dan riwayat grafik di-reset")).toBeVisible();
});

test("permintaan: snapshot and streaming state", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Permintaan" }).first().click();
  await expect(page.getByRole("heading", { name: "Permintaan", exact: true })).toBeVisible();
  await expect(page.getByTestId("requests-table").or(page.getByTestId("requests-empty"))).toBeVisible();
  const off = page.getByTestId("streaming-disabled");
  const start = page.getByRole("button", { name: "Mulai live" });
  await expect(off.or(start)).toBeVisible();
  if (await off.isVisible()) {
    await expect(off).toContainText("satu penulisan disk per query");
    await expect(off.getByRole("link", { name: "menu Opsi" })).toHaveAttribute("href", "/options");
  }
});

test("aktivitas: timeline, kind filter", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Aktivitas" }).first().click();
  await expect(page.getByRole("heading", { name: "Aktivitas", exact: true })).toBeVisible();
  await expect(page.getByTestId("timeline").or(page.getByTestId("activity-empty"))).toBeVisible();
  await page.getByRole("button", { name: "Audit", exact: true }).click();
  await expect(page.getByRole("button", { name: "Audit", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByTestId("timeline").or(page.getByTestId("activity-empty"))).toBeVisible();
  for (const row of await page.locator('[data-testid="timeline"] li').all()) await expect(row).toHaveAttribute("data-kind", "audit");
});

test("390px: monitor pages do not overflow horizontally", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await login(page);
  for (const path of ["/", "/statistics", "/requests", "/activity", "/inspector", "/maintenance", "/docs"]) {
    await page.goto(path);
    await expect(page.locator("h1")).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow, path).toBeLessThanOrEqual(1);
  }
});

test("dokumentasi: table of contents and search", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Dokumentasi" }).click();
  await expect(page.getByRole("heading", { name: "Panduan harian" })).toBeVisible();
  await page.getByRole("navigation", { name: "Daftar isi" }).getByRole("button", { name: "Alur konfigurasi" }).click();
  await expect(page.getByRole("heading", { name: "Alur konfigurasi" })).toBeInViewport();
  await page.getByLabel("Cari di dokumentasi").fill("lockout fail2ban");
  await expect(page.getByRole("heading", { name: "Alur konfigurasi" })).toHaveCount(0);
  await page.getByLabel("Cari di dokumentasi").fill("tidak-ada-kata-ini");
  await expect(page.getByText("Tidak ada bagian yang cocok.")).toBeVisible();
});
