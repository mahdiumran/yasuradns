import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { Fail2banPanel } from "./Fail2banPanel";
import * as q from "../../lib/queries";

vi.mock("../../lib/queries");
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const ok = (data: unknown) => ({ data, isPending: false, isSuccess: true, isError: false }) as never;
const mut = (fn = vi.fn().mockResolvedValue({})) => ({ mutateAsync: fn, isPending: false }) as never;
const settings = { settings: { enabled: true, bantime: "1h", findtime: "10m", maxretry: 5 }, available: true, active: true, live: { bantime: 3600, findtime: 600, maxretry: 5 } };

describe("Fail2banPanel", () => {
  const unban = vi.fn().mockResolvedValue({});
  const del = vi.fn().mockResolvedValue({});
  const add = vi.fn().mockResolvedValue({});
  const save = vi.fn().mockResolvedValue({});
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(q.useFail2banUnban).mockReturnValue(mut(unban));
    vi.mocked(q.useDeleteFail2banWhitelist).mockReturnValue(mut(del));
    vi.mocked(q.useAddWhitelist).mockReturnValue(mut(add));
    vi.mocked(q.useSaveFail2banSettings).mockReturnValue(mut(save));
    vi.mocked(q.useFail2banWhitelist).mockReturnValue(ok([{ id: 3, cidr: "10.0.0.0/24", note: "kantor", created_at: "" }]));
    vi.mocked(q.useFail2banSettings).mockReturnValue(ok(settings));
  });

  it("lists banned IPs, unban, whitelist add/delete and saves settings", () => {
    vi.mocked(q.useFail2banBanned).mockReturnValue(ok({ available: true, active: true, banned: ["1.2.3.4"], bantime: 3600, findtime: 600, maxretry: 5 }));
    render(<Fail2banPanel />);
    expect(screen.getByRole("heading", { name: "Fail2ban → SSH" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Unban 1.2.3.4" }));
    expect(unban).toHaveBeenCalledWith("1.2.3.4");
    fireEvent.click(screen.getByRole("button", { name: "Hapus whitelist 10.0.0.0/24" }));
    expect(del).toHaveBeenCalledWith(3);
    fireEvent.change(screen.getByLabelText("IP atau CIDR"), { target: { value: "192.0.2.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Tambah whitelist" }));
    expect(add).toHaveBeenCalledWith({ cidr: "192.0.2.1", note: "" });
    fireEvent.change(screen.getByLabelText("Maxretry"), { target: { value: "9" } });
    fireEvent.click(screen.getByRole("button", { name: "Simpan dan terapkan" }));
    expect(save).toHaveBeenCalledWith({ enabled: true, bantime: "1h", findtime: "10m", maxretry: 9 });
  });

  it("pages banned IPs by five and steps back when the list shrinks", () => {
    const show = (n: number) => vi.mocked(q.useFail2banBanned).mockReturnValue(ok({ available: true, active: true, banned: Array.from({ length: n }, (_, i) => `192.0.2.${i + 1}`), bantime: 3600, findtime: 600, maxretry: 5 }));
    show(6);
    const { rerender } = render(<Fail2banPanel />);
    expect(screen.getAllByRole("button", { name: /^Unban/ })).toHaveLength(5);
    fireEvent.click(screen.getByRole("button", { name: "Berikutnya" }));
    expect(screen.getAllByRole("button", { name: /^Unban/ })).toHaveLength(1);
    expect(screen.getByText("6–6 dari 6 IP")).toBeInTheDocument();
    show(5);
    rerender(<Fail2banPanel />);
    expect(screen.getAllByRole("button", { name: /^Unban/ })).toHaveLength(5);
    expect(screen.queryByRole("button", { name: "Berikutnya" })).toBeNull();
  });

  it("shows explicit not-installed state and disables settings", () => {
    vi.mocked(q.useFail2banBanned).mockReturnValue(ok({ available: false, reason: "fail2ban tidak terpasang", active: false, banned: [], bantime: 0, findtime: 0, maxretry: 0 }));
    vi.mocked(q.useFail2banSettings).mockReturnValue(ok({ ...settings, available: false, active: false }));
    render(<Fail2banPanel />);
    expect(screen.getAllByText(/fail2ban tidak terpasang/).length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Simpan dan terapkan" })).toBeDisabled();
  });
});
