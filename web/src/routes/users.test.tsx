import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { UsersPage } from "./users";
import { useAuth } from "../lib/auth";
import { useCreateUser, useDeleteUser, useResetUserPassword, useRevokeUserSessions, useUpdateUser, useUsers } from "../lib/queries";

vi.mock("../lib/auth", () => ({ useAuth: vi.fn() }));
vi.mock("../lib/queries", () => ({
  useUsers: vi.fn(), useCreateUser: vi.fn(), useUpdateUser: vi.fn(), useDeleteUser: vi.fn(),
  useResetUserPassword: vi.fn(), useRevokeUserSessions: vi.fn(),
}));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@tanstack/react-router", () => ({ Navigate: ({ to }: { to: string }) => <span>redirect:{to}</span> }));

const actor = { id: 1, username: "root", role: "superuser" as const, totp_enabled: true };
const entries = [
  { id: 1, username: "root", role: "superuser" as const, totp_enabled: true, disabled: false, sessions_count: 1 },
  { id: 2, username: "ops", role: "noc" as const, totp_enabled: false, disabled: true, sessions_count: 0 },
];
const mutate = () => ({ mutateAsync: vi.fn().mockResolvedValue({}), isPending: false });

function setup(overrides: Record<string, unknown> = {}) {
  vi.mocked(useAuth).mockReturnValue({ user: actor, loading: false } as ReturnType<typeof useAuth>);
  vi.mocked(useUsers).mockReturnValue({ data: entries, isPending: false, isSuccess: true, isError: false, refetch: vi.fn() } as never);
  vi.mocked(useCreateUser).mockReturnValue(mutate() as never);
  vi.mocked(useUpdateUser).mockReturnValue(mutate() as never);
  vi.mocked(useDeleteUser).mockReturnValue(mutate() as never);
  vi.mocked(useResetUserPassword).mockReturnValue(mutate() as never);
  vi.mocked(useRevokeUserSessions).mockReturnValue(mutate() as never);
  Object.assign(useUsers as unknown as object, overrides);
  return render(<UsersPage />);
}

describe("UsersPage", () => {
  beforeEach(() => vi.clearAllMocks());
  it("shows user role, 2FA, account state and session count", () => {
    setup();
    expect(screen.getByRole("heading", { name: "Pengguna" })).toBeInTheDocument();
    expect(screen.getByText("Superuser")).toBeInTheDocument();
    expect(screen.getByText("NOC")).toBeInTheDocument();
    expect(screen.getByText("Tidak aktif")).toBeInTheDocument();
    expect(screen.getByText("Nonaktif")).toBeInTheDocument();
  });
  it("renders loading, error and empty states", () => {
    vi.mocked(useAuth).mockReturnValue({ user: actor, loading: false } as ReturnType<typeof useAuth>);
    vi.mocked(useUsers).mockReturnValue({ isPending: true } as never);
    const view = render(<UsersPage />);
    expect(screen.getAllByRole("status")[0]).toHaveTextContent("Memuat daftar pengguna");
    view.unmount();
    vi.mocked(useUsers).mockReturnValue({ isPending: false, isError: true, refetch: vi.fn() } as never);
    const errorView = render(<UsersPage />);
    expect(screen.getByRole("alert")).toHaveTextContent("Daftar pengguna tidak dapat dimuat");
    errorView.unmount();
    vi.mocked(useUsers).mockReturnValue({ data: [], isPending: false, isSuccess: true, isError: false } as never);
    render(<UsersPage />);
    expect(screen.getByText("Belum ada pengguna lain")).toBeInTheDocument();
  });
  it("opens a labeled create form with server-aligned validation", () => {
    setup();
    fireEvent.click(screen.getByRole("button", { name: "Tambah pengguna" }));
    expect(screen.getByLabelText("Nama pengguna")).toHaveAttribute("pattern", "[A-Za-z0-9._-]+");
    expect(screen.getByLabelText("Kata sandi sementara")).toHaveAttribute("minLength", "12");
    expect(screen.getByLabelText("Peran akses")).toBeInTheDocument();
  });
  it("offers account actions with explicit accessible names", () => {
    setup();
    expect(screen.getByRole("button", { name: "Ubah peran ops" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Atur ulang kata sandi ops" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cabut sesi ops" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Nonaktifkan root" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Hapus root" })).toBeDisabled();
  });
  it("redirects users without the superuser role", () => {
    vi.mocked(useAuth).mockReturnValue({ user: { ...actor, role: "noc" }, loading: false } as ReturnType<typeof useAuth>);
    vi.mocked(useUsers).mockReturnValue({ data: [], isPending: false, isSuccess: true } as never);
    render(<UsersPage />);
    expect(screen.getByText("redirect:/")).toBeInTheDocument();
  });
});
