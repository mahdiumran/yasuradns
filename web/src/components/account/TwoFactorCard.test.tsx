import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { TwoFactorCard } from "./TwoFactorCard";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";

vi.mock("../../lib/api", async (orig) => ({ ...(await orig<typeof import("../../lib/api")>()), api: vi.fn() }));
vi.mock("../../lib/auth", () => ({ useAuth: vi.fn() }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const refresh = vi.fn();
const asUser = (totp: boolean) =>
  vi.mocked(useAuth).mockReturnValue({ user: { id: 1, username: "a", role: "superuser", totp_enabled: totp }, refresh } as never);

describe("TwoFactorCard", () => {
  beforeEach(() => vi.clearAllMocks());

  it("sets up with a local QR image, shows the secret once, verifies and shows recovery codes", async () => {
    asUser(false);
    vi.mocked(api).mockResolvedValueOnce({ secret: "ABCDSECRET", otpauth_uri: "otpauth://x", qr_png_base64: "QUJD" });
    render(<TwoFactorCard />);
    fireEvent.click(screen.getByRole("button", { name: /Aktifkan 2FA/ }));
    const img = await screen.findByAltText("Kode QR untuk aplikasi autentikator");
    expect(img.getAttribute("src")).toBe("data:image/png;base64,QUJD");
    expect(screen.getByLabelText(/Kunci manual/)).toHaveValue("ABCDSECRET");
    vi.mocked(api).mockResolvedValueOnce({ recovery_codes: ["aaaaa-bbbbb"] });
    fireEvent.change(screen.getByLabelText("Kode 6 digit"), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Verifikasi dan aktifkan" }));
    expect(await screen.findByText("aaaaa-bbbbb")).toBeInTheDocument();
    expect(screen.queryByLabelText(/Kunci manual/)).toBeNull();
    expect(api).toHaveBeenLastCalledWith("/api/account/2fa/verify", expect.objectContaining({ body: JSON.stringify({ code: "123456" }) }));
    expect(refresh).toHaveBeenCalled();
  });

  it("requires the password to regenerate recovery codes and to disable", async () => {
    asUser(true);
    vi.mocked(api).mockResolvedValueOnce({ recovery_codes: ["new-code-1"] });
    render(<TwoFactorCard />);
    fireEvent.click(screen.getByRole("button", { name: "Buat ulang kode pemulihan" }));
    fireEvent.change(screen.getByLabelText("Kata sandi saat ini"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Buat ulang kode" }));
    expect(await screen.findByText("new-code-1")).toBeInTheDocument();
    expect(api).toHaveBeenLastCalledWith("/api/account/2fa/recovery-codes", expect.objectContaining({ body: JSON.stringify({ password: "pw" }) }));

    vi.mocked(api).mockResolvedValueOnce({ ok: true });
    fireEvent.click(screen.getByRole("button", { name: "Nonaktifkan 2FA" }));
    fireEvent.change(screen.getByLabelText("Kata sandi saat ini"), { target: { value: "pw" } });
    fireEvent.click(screen.getAllByRole("button", { name: "Nonaktifkan 2FA" }).at(-1)!);
    await waitFor(() => expect(api).toHaveBeenLastCalledWith("/api/account/2fa/disable", expect.anything()));
  });
});
