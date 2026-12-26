import { createHmac } from "node:crypto";
import { expect, test, type APIRequestContext, type Page } from "@playwright/test";

const ADMIN = { username: "admin", password: "dev-test-admin-password" };
const NOC = { username: "noc-e2e", password: "noc-e2e-password-1" };
const BASE = "http://127.0.0.1:18090";
const LOCK_IP = "203.0.113.77"; // honoured via X-Forwarded-For from loopback, so 127.0.0.1 is never locked

test.describe.configure({ mode: "serial" });

function base32Decode(s: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/[\s=]/g, "").toUpperCase()) bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  const out: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}

function totp(secret: string, at = Date.now()): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30000)));
  const h = createHmac("sha1", base32Decode(secret)).update(counter).digest();
  const o = h[h.length - 1] & 0xf;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, "0");
}

async function uiLogin(page: Page, u: { username: string; password: string }, waitIn = true) {
  await page.goto("/login");
  await page.getByLabel("Nama pengguna").fill(u.username);
  await page.getByLabel("Kata sandi").fill(u.password);
  await page.getByRole("button", { name: "Masuk" }).click();
  if (waitIn) await expect(page.getByLabel("Menu pengguna")).toBeVisible();
}

async function apiLogin(request: APIRequestContext, u: { username: string; password: string }) {
  const res = await request.post("/api/login", { data: u });
  expect(res.status()).toBe(200);
  const body = await res.json();
  return { csrf: body.data.csrf_token as string };
}

test("superuser creates NOC user", async ({ page }) => {
  await uiLogin(page, ADMIN);
  await page.getByRole("link", { name: "Pengguna" }).click();
  await page.getByRole("button", { name: "Tambah pengguna" }).first().click();
  await page.getByLabel("Nama pengguna").fill(NOC.username);
  await page.getByLabel("Kata sandi sementara").fill(NOC.password);
  await page.getByLabel("Peran akses").selectOption("noc");
  await page.getByRole("button", { name: "Simpan", exact: true }).click();
  const row = page.getByRole("row").filter({ hasText: NOC.username });
  await expect(row).toBeVisible();
  await expect(row).toContainText("NOC");
  await page.getByRole("link", { name: "Audit" }).click();
  const audit = page.getByRole("table", { name: "Log audit" });
  await expect(audit.getByRole("row").filter({ hasText: "user.create" }).first()).toContainText("admin");
  await page.getByLabel("Saring audit").fill("user.create");
  await expect(audit.getByRole("row").filter({ hasText: "config.apply" })).toHaveCount(0);
});

test("NOC: routine maintenance enabled; reset/reboot/security denied in UI and API", async ({ page, playwright }) => {
  await uiLogin(page, NOC);
  await page.getByRole("link", { name: "Maintenance", exact: true }).click();
  await expect(page.getByRole("button", { name: "Reload Unbound" })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Restart Unbound" })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Update Blacklist" })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Reset ke Default" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Reboot Server" })).toBeDisabled();
  await expect(page.getByRole("link", { name: "Keamanan" })).toHaveCount(0);
  await page.goto("/security");
  await expect(page).not.toHaveURL(/\/security$/);
  await expect(page.getByRole("link", { name: "Audit" })).toHaveCount(0);
  await page.goto("/audit");
  await expect(page).not.toHaveURL(/\/audit$/);

  const api = await playwright.request.newContext({ baseURL: BASE });
  const { csrf } = await apiLogin(api, NOC);
  const h = { "X-CSRF-Token": csrf };
  expect((await api.post("/api/maintenance/reset", { headers: h, data: { confirm: "RESET" } })).status()).toBe(403);
  expect((await api.post("/api/maintenance/reboot", { headers: h, data: { confirm: "REBOOT" } })).status()).toBe(403);
  expect((await api.get("/api/security/lockouts")).status()).toBe(403);
  expect((await api.get("/api/security/ports")).status()).toBe(403);
  expect((await api.get("/api/users")).status()).toBe(403);
  expect((await api.post("/api/actions/reload", { headers: h, data: {} })).status()).toBeLessThan(400);
  await api.dispose();
});

test("2FA enable, login requires code, recovery code works once, disable", async ({ page, browser }) => {
  await uiLogin(page, NOC);
  await page.goto("/account");
  await page.getByRole("button", { name: "Aktifkan 2FA" }).click();
  const secret = await page.getByLabel(/Kunci manual/).inputValue();
  await page.getByLabel("Kode 6 digit").fill(totp(secret));
  await page.getByRole("button", { name: "Verifikasi dan aktifkan" }).click();
  const items = page.getByRole("list", { name: "Kode pemulihan" }).getByRole("listitem");
  await expect(items.first()).toBeVisible();
  const codes = await items.allInnerTexts();
  expect(codes.length).toBeGreaterThan(0);
  await expect(page.getByText("Aktif", { exact: true }).first()).toBeVisible();

  // Fresh context: password alone must not yield a session.
  const ctx = await browser.newContext();
  const p2 = await ctx.newPage();
  await uiLogin(p2, NOC, false);
  await expect(p2.getByLabel("Kode verifikasi atau kode pemulihan")).toBeVisible();
  await p2.getByLabel("Kode verifikasi atau kode pemulihan").fill("000000");
  await p2.getByRole("button", { name: "Verifikasi" }).click();
  await expect(p2.getByRole("alert")).toBeVisible();
  await ctx.close();

  // Recovery code works once.
  const ctx2 = await browser.newContext();
  const p3 = await ctx2.newPage();
  await uiLogin(p3, NOC, false);
  await p3.getByLabel("Kode verifikasi atau kode pemulihan").fill(codes[0].trim());
  await p3.getByRole("button", { name: "Verifikasi" }).click();
  await expect(p3.getByRole("link", { name: "Maintenance", exact: true })).toBeVisible();
  await ctx2.close();

  const ctx3 = await browser.newContext();
  const p4 = await ctx3.newPage();
  await uiLogin(p4, NOC, false);
  await p4.getByLabel("Kode verifikasi atau kode pemulihan").fill(codes[0].trim());
  await p4.getByRole("button", { name: "Verifikasi" }).click();
  await expect(p4.getByRole("alert")).toBeVisible();
  await expect(p4.getByRole("link", { name: "Maintenance", exact: true })).toHaveCount(0);
  await ctx3.close();

  // Disable from the still-open original session.
  await page.getByRole("button", { name: "Nonaktifkan 2FA" }).click();
  await page.locator("#twofa-password").fill(NOC.password);
  await page.getByRole("button", { name: "Nonaktifkan 2FA" }).last().click();
  await expect(page.getByRole("button", { name: "Aktifkan 2FA" })).toBeVisible();
});

test("lockout list shows locked IP after 5 failures; unlock", async ({ page, playwright }) => {
  await uiLogin(page, ADMIN);
  const attacker = await playwright.request.newContext({ baseURL: BASE, extraHTTPHeaders: { "X-Forwarded-For": LOCK_IP } });
  for (let i = 0; i < 5; i++) {
    expect((await attacker.post("/api/login", { data: { username: "ghost", password: "wrong-password-1" } })).status()).toBe(401);
  }
  expect((await attacker.post("/api/login", { data: ADMIN })).status()).toBe(429);

  await page.getByRole("link", { name: "Keamanan" }).click();
  const row = page.getByRole("row").filter({ hasText: LOCK_IP });
  await expect(row).toContainText("Terkunci");
  await row.getByRole("button", { name: `Buka kunci ${LOCK_IP}` }).click();
  await expect(page.getByRole("row").filter({ hasText: LOCK_IP }).getByText("Terkunci")).toHaveCount(0);
  expect((await attacker.post("/api/login", { data: ADMIN })).status()).toBe(200);
  await attacker.dispose();
});

test("fail2ban settings save, whitelist add/delete, unavailable-safe", async ({ page }) => {
  await uiLogin(page, ADMIN);
  await page.getByRole("link", { name: "Keamanan" }).click();
  const form = page.getByRole("form", { name: "Pengaturan jail SSH" });
  await expect(form).toBeVisible();
  const wl = "198.51.100.0/24";
  await page.getByLabel("IP atau CIDR").fill(wl);
  await page.getByRole("button", { name: "Tambah whitelist" }).click();
  const row = page.getByRole("row").filter({ hasText: wl });
  await expect(row).toBeVisible();

  if (await form.getByLabel("Bantime").isEnabled()) {
    await form.getByLabel("Bantime").fill("2h");
    await form.getByLabel("Findtime").fill("20m");
    await form.getByLabel("Maxretry").fill("4");
    await form.getByRole("button", { name: "Simpan dan terapkan" }).click();
    await expect(page.getByText("Pengaturan fail2ban diterapkan")).toBeVisible();
  } else {
    await expect(page.getByText("fail2ban tidak terpasang").first()).toBeVisible();
    await expect(form.getByRole("button", { name: "Simpan dan terapkan" })).toBeDisabled();
  }

  await row.getByRole("button", { name: `Hapus whitelist ${wl}` }).click();
  await expect(page.getByRole("row").filter({ hasText: wl })).toHaveCount(0);
});

test("port forms require UBAH PORT", async ({ page }) => {
  await uiLogin(page, ADMIN);
  await page.getByRole("link", { name: "Keamanan" }).click();
  for (const title of ["Web", "SSH"]) {
    const form = page.getByRole("form", { name: `Ubah port ${title}` });
    const submit = form.getByRole("button", { name: `Ubah port ${title}` });
    await expect(submit).toBeDisabled();
    if (await form.getByLabel("Port baru").isEnabled()) {
      await form.getByLabel("Port baru").fill("2222");
      await form.getByLabel(/Ketik UBAH PORT/).fill("ubah port");
      await expect(submit).toBeDisabled(); // phrase is case-sensitive; never submit a real change
      await form.getByLabel(/Ketik UBAH PORT/).fill("UBAH PORT");
      await expect(submit).toBeEnabled();
      await form.getByLabel(/Ketik UBAH PORT/).fill("");
      await expect(submit).toBeDisabled();
    }
  }
});

test("reset keeps admin login and NOC user; reboot needs REBOOT", async ({ page, playwright }) => {
  await uiLogin(page, ADMIN);
  await page.getByRole("link", { name: "Maintenance", exact: true }).click();

  await page.getByRole("button", { name: "Reset ke Default" }).click();
  const run = page.getByRole("button", { name: "Jalankan" });
  await expect(run).toBeDisabled();
  await page.getByLabel(/Ketik RESET/).fill("RESET");
  await expect(run).toBeEnabled();
  await run.click();
  await expect(page.getByTestId("job-status")).toHaveText("Berhasil", { timeout: 20000 });
  await page.keyboard.press("Escape");

  const api = await playwright.request.newContext({ baseURL: BASE });
  await apiLogin(api, ADMIN);
  const users = await (await api.get("/api/users")).json();
  expect(users.data.map((u: { username: string }) => u.username)).toEqual(expect.arrayContaining(["admin", NOC.username]));
  const noc = await playwright.request.newContext({ baseURL: BASE });
  await apiLogin(noc, NOC);

  await page.getByRole("button", { name: "Hapus Log & Statistik" }).click();
  await page.getByLabel(/Ketik HAPUS/).fill("HAPUS");
  await page.getByRole("button", { name: "Jalankan" }).click();
  await expect(page.getByText("Hapus Log & Statistik berhasil")).toBeVisible();

  await page.getByRole("button", { name: "Reboot Server" }).click();
  const run2 = page.getByRole("button", { name: "Jalankan" });
  await expect(run2).toBeDisabled();
  await page.getByLabel(/Ketik REBOOT/).fill("REBOOT");
  await run2.click();
  await expect(page.getByRole("alert").filter({ hasText: "koneksi panel akan terputus" })).toBeVisible();

  const audit = await (await api.get("/api/audit?limit=200")).json();
  const actions: string[] = audit.data.map((a: { action: string }) => a.action);
  for (const a of ["user.create", "security.lockout.unlock"]) expect(actions).toContain(a);
  expect(actions.some((a) => a.includes("reset"))).toBe(true);
  expect(actions.some((a) => a.includes("reboot"))).toBe(true);
  await api.dispose();
  await noc.dispose();
});
