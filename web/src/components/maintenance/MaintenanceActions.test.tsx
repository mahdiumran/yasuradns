import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MaintenanceActions } from "./MaintenanceActions";
import * as q from "../../lib/queries";
import * as auth from "../../lib/auth";

vi.mock("../../lib/queries");
vi.mock("../../lib/auth");
vi.mock("../jobs/JobLogDialog", () => ({ JobLogDialog: ({ jobId }: { jobId: string | null }) => (jobId ? <div>log {jobId}</div> : null) }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), message: vi.fn() } }));

const mutateAsync = vi.fn();
const asRole = (role: string) => vi.mocked(auth.useAuth).mockReturnValue({ user: { role } } as never);

describe("MaintenanceActions", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mutateAsync.mockResolvedValue({ ok: true });
    vi.mocked(q.useMaintenanceAction).mockReturnValue({ mutateAsync, isPending: false } as never);
    asRole("superuser");
  });

  it("shows consequence and runs reload without a phrase", async () => {
    render(<MaintenanceActions />);
    fireEvent.click(screen.getByRole("button", { name: "Reload Unbound" }));
    expect(screen.getByText(/Restart tidak dilakukan/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Jalankan" }));
    await waitFor(() => expect(mutateAsync).toHaveBeenCalledWith({ path: "/api/actions/reload", body: undefined }));
  });

  it("reset needs the exact phrase, states preservation, and streams the job log", async () => {
    mutateAsync.mockResolvedValue({ job_id: "job-1" });
    render(<MaintenanceActions />);
    fireEvent.click(screen.getByRole("button", { name: "Reset ke Default" }));
    expect(screen.getByText(/DIPERTAHANKAN: pengguna, kata sandi admin/)).toBeInTheDocument();
    const go = screen.getByRole("button", { name: "Jalankan" });
    expect(go).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Ketik RESET untuk konfirmasi"), { target: { value: "reset" } });
    expect(go).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Ketik RESET untuk konfirmasi"), { target: { value: "RESET" } });
    fireEvent.click(go);
    await waitFor(() => expect(mutateAsync).toHaveBeenCalledWith({ path: "/api/maintenance/reset", body: { confirm: "RESET" } }));
    expect(await screen.findByText("log job-1")).toBeInTheDocument();
  });

  it("reboot shows a disconnect message after confirmation", async () => {
    mutateAsync.mockResolvedValue({ queued: true, message: "Server akan reboot." });
    render(<MaintenanceActions />);
    fireEvent.click(screen.getByRole("button", { name: "Reboot Server" }));
    fireEvent.change(screen.getByLabelText("Ketik REBOOT untuk konfirmasi"), { target: { value: "REBOOT" } });
    fireEvent.click(screen.getByRole("button", { name: "Jalankan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("tidak akan merespons");
  });

  it("NOC cannot use superuser-only actions; viewer cannot use any", () => {
    asRole("noc");
    const { unmount } = render(<MaintenanceActions />);
    expect(screen.getByRole("button", { name: "Reload Unbound" })).toBeEnabled();
    for (const n of ["Hapus Log & Statistik", "Reset ke Default", "Reboot Server"]) expect(screen.getByRole("button", { name: n })).toBeDisabled();
    unmount();
    asRole("viewer");
    render(<MaintenanceActions />);
    expect(screen.getByRole("button", { name: "Reload Unbound" })).toBeDisabled();
  });
});
