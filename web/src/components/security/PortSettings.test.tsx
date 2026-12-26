import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { PortSettings } from "./PortSettings";
import * as q from "../../lib/queries";

vi.mock("../../lib/queries");
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), message: vi.fn() } }));

const data = { available: true, web: 40443, ssh: 22, web_managed: true, ssh_managed: false, listeners: [22, 53, 40443], confirm_phrase: "UBAH PORT", warnings: { web: ["Koneksi Anda saat ini melalui port 40443."], ssh: ["Sesi SSH dapat terputus."] } };

describe("PortSettings", () => {
  const sshChange = vi.fn().mockResolvedValue({ kind: "ssh", old_port: 22, new_port: 2222, old_still_open: true });
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(q.usePorts).mockReturnValue({ data, isPending: false, isError: false } as never);
    vi.mocked(q.useChangePort).mockImplementation(((kind: string) => ({ mutateAsync: kind === "ssh" ? sshChange : vi.fn(), isPending: false })) as never);
  });

  it("shows ports and warnings, and requires the typed phrase", async () => {
    render(<PortSettings />);
    expect(screen.getByText("Koneksi Anda saat ini melalui port 40443.")).toBeInTheDocument();
    const submit = screen.getByRole("button", { name: "Ubah port SSH" });
    const [, newPort] = screen.getAllByLabelText("Port baru");
    const [, phrase] = screen.getAllByLabelText("Ketik UBAH PORT untuk konfirmasi");
    fireEvent.change(newPort, { target: { value: "2222" } });
    expect(submit).toBeDisabled();
    fireEvent.change(phrase, { target: { value: "ubah port" } });
    expect(submit).toBeDisabled();
    fireEvent.change(phrase, { target: { value: "UBAH PORT" } });
    expect(submit).toBeEnabled();
    fireEvent.click(submit);
    await waitFor(() => expect(sshChange).toHaveBeenCalledWith({ port: 2222, confirm: "UBAH PORT" }));
  });

  it("disables forms when unavailable", () => {
    vi.mocked(q.usePorts).mockReturnValue({ data: { ...data, available: false, reason: "perintah ss tidak tersedia" }, isPending: false, isError: false } as never);
    render(<PortSettings />);
    expect(screen.getByRole("status")).toHaveTextContent("tidak tersedia");
    expect(screen.getByRole("button", { name: "Ubah port Web" })).toBeDisabled();
  });
});
