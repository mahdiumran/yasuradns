import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { LockoutList } from "./LockoutList";
import { useAddWhitelist, useLockouts, useUnlockIP } from "../../lib/queries";

vi.mock("../../lib/queries", () => ({ useLockouts: vi.fn(), useUnlockIP: vi.fn(), useAddWhitelist: vi.fn() }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const row = { ip: "7.7.7.7", failures: 5, last_attempt: "2026-12-22T10:00:00Z", locked_until: "2026-12-22T10:15:00Z", remaining_seconds: 125, locked: true };

describe("LockoutList", () => {
  const unlock = vi.fn().mockResolvedValue({});
  const wl = vi.fn().mockResolvedValue({});
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(useUnlockIP).mockReturnValue({ mutateAsync: unlock } as never);
    vi.mocked(useAddWhitelist).mockReturnValue({ mutateAsync: wl } as never);
  });
  it("shows status, failures, remaining time and runs actions", () => {
    vi.mocked(useLockouts).mockReturnValue({ data: [row], isPending: false, isSuccess: true, isError: false } as never);
    render(<LockoutList />);
    expect(screen.getByText("7.7.7.7")).toBeInTheDocument();
    expect(screen.getByText("Terkunci")).toBeInTheDocument();
    expect(screen.getByText("2m 05d")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Buka kunci 7.7.7.7" }));
    expect(unlock).toHaveBeenCalledWith("7.7.7.7");
    fireEvent.click(screen.getByRole("button", { name: "Whitelist 7.7.7.7" }));
    expect(wl).toHaveBeenCalledWith({ cidr: "7.7.7.7", note: "dari daftar lockout" });
  });
  it("renders empty state", () => {
    vi.mocked(useLockouts).mockReturnValue({ data: [], isPending: false, isSuccess: true, isError: false } as never);
    render(<LockoutList />);
    expect(screen.getByText("Tidak ada IP yang terkunci.")).toBeInTheDocument();
  });
});
