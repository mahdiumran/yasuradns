import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { PendingChanges } from "./PendingChanges";
import * as q from "../../lib/queries";
import * as auth from "../../lib/auth";
import * as ca from "../config/ConfigActions";

vi.mock("../../lib/queries");
vi.mock("../../lib/auth");
vi.mock("../config/ConfigActions");
vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: unknown }) => <a href="#">{children as never}</a> }));

const openApply = vi.fn();
const status = (pending: boolean) =>
  vi.mocked(q.useConfigStatus).mockReturnValue({
    isLoading: false,
    data: { pending, activation: { kind: pending ? "reload" : "none" }, draft_revision: 3, applied_revision: 2 },
  } as never);

describe("PendingChanges", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(ca.useConfigActions).mockReturnValue({ openApply } as never);
    vi.mocked(auth.useAuth).mockReturnValue({ user: { role: "noc" } } as never);
    vi.mocked(q.useConfigDiff).mockReturnValue({
      isLoading: false,
      isError: false,
      data: { files: [{ path: "/etc/unbound/unbound.conf", status: "modified", patch: "--- a\n+++ b\n@@ -1 +1 @@\n-old\n+new\n" }] },
    } as never);
  });

  it("shows what changes and opens the guarded apply dialog", () => {
    status(true);
    render(<PendingChanges />);
    expect(screen.getByText("1 file berubah")).toBeInTheDocument();
    expect(screen.getByText("/etc/unbound/unbound.conf")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Terapkan perubahan" }));
    expect(openApply).toHaveBeenCalled();
  });

  it("shows an empty state and no apply button without a draft", () => {
    status(false);
    render(<PendingChanges />);
    expect(screen.getByText(/Tidak ada perubahan tertunda/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Terapkan perubahan" })).toBeNull();
  });

  it("viewer can review but not apply", () => {
    status(true);
    vi.mocked(auth.useAuth).mockReturnValue({ user: { role: "viewer" } } as never);
    render(<PendingChanges />);
    expect(screen.getByRole("button", { name: "Terapkan perubahan" })).toBeDisabled();
  });
});
