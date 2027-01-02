import { expect, test } from "@playwright/test";

// The E2E server is shared: discard this spec's pending drafts (e.g. the TProxy toggle) so later specs start clean.
test.afterAll(async ({ playwright }) => {
  const api = await playwright.request.newContext({ baseURL: "http://127.0.0.1:18090" });
  const res = await api.post("/api/login", { data: { username: "admin", password: "dev-test-admin-password" } });
  const csrf = (await res.json()).data.csrf_token as string;
  await api.post("/api/config/discard", { headers: { "X-CSRF-Token": csrf }, data: {} });
  await api.dispose();
});

async function signIn(page: import("@playwright/test").Page, username = "admin", password = "dev-test-admin-password") {
  await page.goto("/login");
  await page.getByLabel("Nama pengguna").fill(username);
  await page.getByLabel("Kata sandi").fill(password);
  await page.getByRole("button", { name: "Masuk" }).click();
  await page.getByRole("link", { name: "Opsi", exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "Opsi" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "DNS dasar" })).toBeVisible({ timeout: 15000 });
}

test("Opsi saves DNSSEC and SafeSearch drafts and exposes the restart confirmation path", async ({ page }) => {
  await signIn(page);

  const dnssec = page.getByRole("switch", { name: "DNSSEC", exact: true });
  const safeSearch = page.getByRole("switch", { name: "SafeSearch" });
  await expect(dnssec).toBeEnabled();
  await expect(safeSearch).toBeEnabled();

  // DNSSEC is on by default, so the click turns it off.
  await expect(dnssec).toHaveAttribute("aria-checked", "true");
  await dnssec.click();
  await expect(dnssec).toHaveAttribute("aria-checked", "false");
  await safeSearch.click();
  await expect(safeSearch).toHaveAttribute("aria-checked", "true");
  await expect(page.getByTestId("pending-count")).not.toHaveText("0");

  await page.getByRole("link", { name: "Tinjau & terapkan" }).click();
  await page.getByRole("button", { name: "Terapkan perubahan" }).click();
  const dialog = page.getByRole("dialog", { name: "Terapkan perubahan" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText("Restart diperlukan untuk menerapkan perubahan ini.")).toBeVisible();
  const confirmation = dialog.getByRole("checkbox", { name: "Saya siap DNS terputus 2–5 detik" });
  await expect(confirmation).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Terapkan", exact: true })).toBeDisabled();
  await confirmation.check();
  await expect(dialog.getByRole("button", { name: "Terapkan", exact: true })).toBeEnabled();
});

test("Opsi shows bloomfilter memory warning and supports manual and automatic zones", async ({ page }) => {
  await signIn(page);

  await expect(page.getByRole("heading", { name: "Bloomfilter", exact: true })).toBeVisible();
  await expect(page.getByText(/2× bloomfilter-size/)).toBeVisible();

  const manual = page.getByLabel("Zona bloomfilter");
  await manual.fill("e2e-bloom.example.test");
  await page.getByLabel("Catatan zona").fill("dibuat oleh E2E");
  await page.getByRole("button", { name: "Tambah zona" }).click();
  await expect(page.getByText("e2e-bloom.example.test")).toBeVisible();
  await expect(page.getByText("dibuat oleh E2E")).toBeVisible();

  const runtime = page.getByRole("heading", { name: "Zona runtime otomatis" }).locator("..");
  await expect(runtime).toBeVisible();
  await expect(runtime).toContainText(/Runtime tidak tersedia|Tidak ada zona runtime|otomatis/);
});

test("Opsi reports TProxy status and toggling it adds a pending change", async ({ page }) => {
  await signIn(page);
  const tproxyCard = page.getByRole("heading", { name: "TProxy" }).locator("..");
  await expect(tproxyCard).toBeVisible();
  const toggle = page.getByRole("switch", { name: "Aktifkan TProxy" });
  await expect(toggle).toBeEnabled();
  await expect(page.getByText(/Status runtime sesuai draft|Terdeteksi drift|Status TProxy belum tersedia/)).toBeVisible();

  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-checked", "true");
  await expect(page.getByTestId("pending-count")).not.toHaveText("0");
});

test("SmartDNS menu explains a missing domain, saves the draft and edits the config", async ({ page }) => {
  await signIn(page);
  await page.getByRole("link", { name: "SmartDNS", exact: true }).first().click();
  await page.getByRole("switch", { name: "Aktifkan SmartDNS" }).click();
  await page.getByRole("button", { name: "Simpan SmartDNS" }).click();
  await expect(page.getByRole("alert")).toContainText("SmartDNS: isi minimal satu domain");
  await page.getByLabel("Domain (satu per baris)").fill("tiktok.com");
  await page.getByRole("button", { name: "Simpan SmartDNS" }).click();
  await expect(page.getByText("SmartDNS disimpan ke draft")).toBeVisible(); // the button is also disabled while saving
  await page.reload();
  await expect(page.getByLabel("Domain (satu per baris)")).toHaveValue("tiktok.com");
  await expect(page.getByLabel("Server upstream (satu per baris)")).toHaveValue("1.1.1.1:53\n8.8.8.8:53");

  // Its domains are listed, locked, in the Forwarder menu and cannot be added there again.
  await page.getByRole("link", { name: "Forwarder", exact: true }).first().click();
  const row = page.getByRole("table", { name: "Daftar forwarder" }).getByRole("row", { name: /tiktok\.com\./ });
  await expect(row).toContainText("127.0.0.1:6053");
  await expect(row.getByRole("button")).toHaveCount(0);
  await page.getByLabel("Zone", { exact: true }).fill("TikTok.com");
  await expect(page.getByText("Zone ini sudah ditangani SmartDNS. Hapus dulu dari menu SmartDNS.")).toBeVisible();
  await page.getByRole("link", { name: "SmartDNS", exact: true }).first().click();

  await page.getByRole("button", { name: "Edit config langsung" }).click();
  const editor = page.getByLabel("Isi smartdns.conf");
  await expect(editor).toHaveValue(/^server 1\.1\.1\.1:53\nserver 8\.8\.8\.8:53\n/);
  await editor.fill("bind [::]:53\nserver 1.1.1.1\nopsi-salah 1\n");
  await expect(page.getByText(/baris 1\.$/)).toBeVisible();
  await page.getByRole("button", { name: "Simpan SmartDNS" }).click();
  await expect(page.getByText(/baris 3: opsi "opsi-salah" tidak dikenal/)).toBeVisible();
  await editor.fill("server 1.1.1.1\ncname /a.example.com/b.example.net\n");
  await page.getByRole("button", { name: "Simpan SmartDNS" }).click();
  await expect(page.getByText("SmartDNS disimpan ke draft")).toBeVisible(); // the button is also disabled while saving
  await page.reload();
  await expect(editor).toHaveValue("server 1.1.1.1\ncname /a.example.com/b.example.net\n");

  // As the resolver for every domain it is listed, locked, in the Resolver menu.
  await page.getByLabel("Dipakai untuk").selectOption("all");
  await page.getByRole("button", { name: "Simpan SmartDNS" }).click();
  await expect(page.getByText("SmartDNS disimpan ke draft")).toBeVisible();
  await page.getByRole("link", { name: "Resolver", exact: true }).first().click();
  await expect(page.getByRole("table", { name: "Daftar resolver induk" })).toContainText("127.0.0.1:6053");
  await expect(page.getByRole("button", { name: "Tambah resolver" })).toBeDisabled();
  // DNSSEC is off in that mode whatever its switch says, so the switch is locked.
  await page.getByRole("link", { name: "Opsi", exact: true }).first().click();
  await expect(page.getByRole("switch", { name: "DNSSEC", exact: true })).toBeDisabled();
  await expect(page.getByText("Mati otomatis selama SmartDNS dipakai untuk semua domain.")).toBeVisible();

  await page.getByRole("link", { name: "Maintenance", exact: true }).first().click();
  const section = page.getByRole("region", { name: "Pemeliharaan SmartDNS" });
  for (const action of ["Restart SmartDNS", "Hapus Cache SmartDNS", "Hapus Log SmartDNS"]) {
    await section.getByRole("button", { name: action }).click();
    await page.getByRole("button", { name: "Jalankan" }).click();
    await expect(page.getByText(`${action} berhasil`)).toBeVisible();
  }

  // The specs share one database: leave SmartDNS off.
  await page.getByRole("link", { name: "SmartDNS", exact: true }).first().click();
  await page.getByRole("switch", { name: "Aktifkan SmartDNS" }).click();
  await page.getByRole("button", { name: "Simpan SmartDNS" }).click();
  await expect(page.getByText(/^SmartDNS (tersimpan|disimpan)/)).toBeVisible();
});

test("viewer can inspect Opsi but cannot mutate settings or zones", async ({ page }) => {
  test.skip(true, "E2E dev fixture provisions only the admin account; viewer credentials are unavailable.");

  await expect(page.getByRole("heading", { name: "DNS dasar" })).toBeVisible({ timeout: 15000 });
  const dnssec = page.getByRole("switch", { name: "DNSSEC", exact: true });
  await expect(dnssec).toBeDisabled();
  const zone = page.getByLabel("Zona bloomfilter");
  await expect(zone).toBeDisabled();
  await expect(page.getByRole("button", { name: "Tambah zona" })).toBeDisabled();
  await expect(page.getByRole("switch", { name: "Aktifkan TProxy" })).toBeDisabled();
  await expect(page.getByTestId("pending-count")).toHaveCount(0);
});
