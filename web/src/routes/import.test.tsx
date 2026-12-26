import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ImportPage } from "./import";
import { useAuth } from "../lib/auth";
import { useConfigStatus, useImportScan, useImportStatus, useStartImport } from "../lib/queries";

vi.mock("../lib/auth", () => ({ useAuth: vi.fn() }));
vi.mock("../lib/queries", () => ({
  useImportScan: vi.fn(), useImportStatus: vi.fn(), useConfigStatus: vi.fn(), useStartImport: vi.fn(), useJobPoll: vi.fn(() => ({ data: undefined })),
}));
vi.mock("../components/jobs/JobLogDialog", () => ({ JobLogDialog: ({ jobId }: { jobId: string | null }) => (jobId ? <div>log {jobId}</div> : null) }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@tanstack/react-router", () => ({ Navigate: ({ to }: { to: string }) => <span>redirect:{to}</span>, Link: ({ children }: { children: string }) => <a>{children}</a> }));

const summary = {
  detected: true,
  files: [{ path: "/var/www/manage/whitelist.db", kind: "whitelist", status: "partial", count: 2, skipped: [{ line: 3, value: "x!", reason: "domain tidak valid" }] }],
  counts: { whitelist: 2 },
  conflicts: [{ kind: "domain", value: "both.example", reason: "ada di whitelist dan blacklist" }],
  users: [{ username: "ops", role: "noc", source: "auth.db" }],
  stripped_modeled: ["interface: 0.0.0.0"],
};
const mutateAsync = vi.fn().mockResolvedValue({ job_id: "j1" });

function setup(data: unknown = { summary, custom_snippet: "server:\n    cookie-secret: [disembunyikan]" }, role = "superuser") {
  vi.mocked(useAuth).mockReturnValue({ user: { id: 1, username: "root", role }, loading: false } as never);
  vi.mocked(useImportScan).mockReturnValue({ data, isPending: false, isError: false, isFetching: false, refetch: vi.fn() } as never);
  vi.mocked(useImportStatus).mockReturnValue({ data: { visible: true, imported: false } } as never);
  vi.mocked(useConfigStatus).mockReturnValue({ data: { draft_revision: 4 } } as never);
  vi.mocked(useStartImport).mockReturnValue({ mutateAsync, isPending: false } as never);
  return render(<QueryClientProvider client={new QueryClient()}><ImportPage /></QueryClientProvider>);
}
const next = () => fireEvent.click(screen.getByRole("button", { name: "Berikutnya" }));

describe("ImportPage", () => {
  beforeEach(() => vi.clearAllMocks());

  it("walks report, conflicts and snippet, then requires backup ack to migrate", () => {
    setup();
    const report = screen.getByRole("table", { name: "Laporan per file" });
    expect(within(report).getByText("Sebagian")).toBeInTheDocument();
    expect(report).toHaveTextContent("Baris 3: domain tidak valid x!");
    next();
    expect(screen.getByTestId("import-conflicts")).toHaveTextContent("both.example");
    expect(screen.getByTestId("import-roles")).toHaveTextContent("ops");
    next();
    expect(screen.getByTestId("import-snippet")).toHaveTextContent("cookie-secret: [disembunyikan]");
    expect(screen.getByTestId("import-stripped")).toHaveTextContent("interface: 0.0.0.0");
    next();
    const migrate = screen.getByRole("button", { name: "Jalankan migrasi" });
    expect(migrate).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/buat cadangan sebelum migrasi/));
    fireEvent.click(migrate);
    expect(mutateAsync).toHaveBeenCalledWith({ path: "migrate", body: { expected_revision: 4, backup_ack: true, apply: false } });
  });

  it("disables the import when there is no legacy panel", () => {
    setup({ summary: { detected: false, files: null, counts: {} }, custom_snippet: "" });
    expect(screen.getByTestId("import-empty")).toHaveTextContent("Panel lama tidak ditemukan");
    expect(screen.getByRole("button", { name: "Buat draft" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Jalankan migrasi" })).not.toBeInTheDocument();
  });

  it("redirects non-superusers", () => {
    setup(undefined, "noc");
    expect(screen.getByText("redirect:/")).toBeInTheDocument();
  });
});
