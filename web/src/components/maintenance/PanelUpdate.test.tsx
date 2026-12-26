import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { PanelUpdate } from "./PanelUpdate";
import * as q from "../../lib/queries";
import * as auth from "../../lib/auth";

vi.mock("../../lib/queries");
vi.mock("../../lib/auth");
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const mutateAsync = vi.fn();
const setup = (role: string, info: unknown, status: unknown = {}) => {
  vi.mocked(auth.useAuth).mockReturnValue({ user: { role } } as never);
  vi.mocked(q.usePanelUpdate).mockReturnValue({ data: info, refetch: vi.fn() } as never);
  vi.mocked(q.usePanelUpdateStatus).mockReturnValue({ data: status, refetch: vi.fn() } as never);
  vi.mocked(q.useStartPanelUpdate).mockReturnValue({ mutateAsync, isPending: false } as never);
};
const available = { current: "2.0.0", configured: true, newer: true, latest: { version: "2.1.0", notes: "<img src=x> perbaikan", published_at: "" } };

describe("PanelUpdate", () => {
  beforeEach(() => vi.clearAllMocks());

  it("starts the shown version only after typing UPDATE, and shows notes as plain text", async () => {
    mutateAsync.mockResolvedValue({ state: "running" });
    setup("superuser", available);
    render(<PanelUpdate />);
    expect(screen.getByText("<img src=x> perbaikan")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Perbarui ke v2.1.0/ }));
    const go = screen.getByRole("button", { name: "Perbarui" });
    expect(go).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Ketik UPDATE untuk konfirmasi"), { target: { value: "UPDATE" } });
    fireEvent.click(go);
    await waitFor(() => expect(mutateAsync).toHaveBeenCalledWith("2.1.0"));
  });

  it("hides the button while running, on source builds, and when up to date; reports failures", () => {
    setup("superuser", available, { state: "running", version: "2.1.0" });
    const { rerender } = render(<PanelUpdate />);
    expect(screen.getByRole("status")).toHaveTextContent("Memasang v2.1.0");
    expect(screen.queryByRole("button", { name: /Perbarui ke/ })).toBeNull();
    setup("superuser", { current: "2.0.0", configured: false, newer: false }, { state: "failed", version: "2.1.0", message: "tidak sehat" });
    rerender(<PanelUpdate />);
    expect(screen.getByText(/tidak berasal dari rilis GitHub/)).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("tidak sehat");
    setup("superuser", { ...available, newer: false });
    rerender(<PanelUpdate />);
    expect(screen.getByText(/sudah memakai versi terbaru/)).toBeInTheDocument();
  });

  it("is superuser only", () => {
    setup("noc", available);
    const { container } = render(<PanelUpdate />);
    expect(container).toBeEmptyDOMElement();
  });
});
