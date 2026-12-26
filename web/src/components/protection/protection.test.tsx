import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ConflictBadge } from "./ConflictBadge";
import { BulkPasteDialog } from "./BulkPasteDialog";
import { SourceTestResultState } from "./SourceTestResult";
import { TrustVerdict } from "./TrustVerdict";
import { TrustSearchCap } from "./TrustSearchCap";
import type { TrustLookupResult } from "../../lib/types";

describe("protection components", () => {
  it("renders the conflict badge and conflicting entry detail", () => {
    render(<ConflictBadge conflict conflicts={["blocked.example"]} />);
    expect(screen.getByTestId("conflict-badge")).toHaveTextContent("Juga ada di blacklist");
    expect(screen.getByTestId("conflict-badge")).toHaveAttribute("title", "Konflik: blocked.example");
  });

  it("reports bulk paste invalid lines and duplicates by line number", () => {
    render(<BulkPasteDialog open onClose={() => undefined} onSubmit={() => undefined} existingValues={["known.example"]} />);
    fireEvent.change(screen.getByLabelText("Daftar domain / URL"), {
      target: { value: "valid.example\nnot a domain\nknown.example\nvalid.example" },
    });
    expect(screen.getByText(/Baris 2:/)).toBeInTheDocument();
    expect(screen.getByLabelText("Duplikat yang dilewati")).toHaveTextContent("#4 valid.example");
    expect(screen.getByText(/2 baris duplikat dilewati/)).toBeInTheDocument();
  });

  it("shows successful source test counts, latency, and rejected preview", () => {
    render(<SourceTestResultState result={{
      source_id: 3, ok: true, http_status: 200, bytes: 2048, latency_ms: 250, domains: 120, rejected_total: 1,
      rejected: [{ line: 12, value: "bad value", reason: "domain tidak valid" }],
    }} />);
    expect(screen.getByText("Uji berhasil")).toBeInTheDocument();
    expect(screen.getByText(/120/)).toBeInTheDocument();
    expect(screen.getByText(/250 ms/)).toBeInTheDocument();
    expect(screen.getByText(/baris 12: bad value/)).toBeInTheDocument();
  });

  it("renders the precedence chain and the keyword search cap", () => {
    const lookup: TrustLookupResult = {
      domain: "ads.example", verdict: "whitelisted", chain: ["whitelist cocok: example"],
      whitelisted: true, blacklisted_local: false, blacklisted_cdb: false,
      whitelist: { matched: true, entry: "example" }, local: { matched: false },
      cdb: { available: true, hit: false },
    };
    render(<><TrustVerdict result={lookup} /><TrustSearchCap limit={100} truncated /></>);
    expect(screen.getAllByTestId("verdict-step")).toHaveLength(4);
    expect(screen.getByText("Whitelist")).toBeInTheDocument();
    expect(screen.getByTestId("trust-search-cap")).toHaveTextContent("Hasil mencapai batas 100");
  });
});
