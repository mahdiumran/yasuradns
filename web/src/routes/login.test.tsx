import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { LoginPage } from "./login";
import { useAuth } from "../lib/auth";

vi.mock("../lib/auth", () => ({ useAuth: vi.fn() }));
vi.mock("@tanstack/react-router", () => ({ useNavigate: () => vi.fn() }));

describe("LoginPage two-step", () => {
  beforeEach(() => vi.clearAllMocks());
  it("asks for a code after password when mfa is required, then completes login", async () => {
    const login = vi.fn().mockResolvedValue({ mfaToken: "tok" });
    const login2fa = vi.fn().mockResolvedValue(undefined);
    vi.mocked(useAuth).mockReturnValue({ user: null, login, login2fa } as never);
    render(<LoginPage />);
    fireEvent.change(screen.getByLabelText("Nama pengguna"), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText("Kata sandi"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Masuk" }));
    const codeInput = await screen.findByLabelText("Kode verifikasi atau kode pemulihan");
    expect(screen.queryByLabelText("Kata sandi")).toBeNull();
    fireEvent.change(codeInput, { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Verifikasi" }));
    await waitFor(() => expect(login2fa).toHaveBeenCalledWith("tok", "123456"));
  });
});
