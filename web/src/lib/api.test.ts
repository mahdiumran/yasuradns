import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, setCSRFToken } from "./api";

const fetchMock = vi.fn();

describe("api client", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    fetchMock.mockReset();
  });

  it("sends the csrf header and draft revision", async () => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ data: { ok: true }, meta: {} }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    setCSRFToken("tok");
    await api("/api/lamanlabuh", {
      method: "PUT",
      body: JSON.stringify({ ips: [] }),
      draftRevision: 7,
    });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/lamanlabuh");
    expect(init.headers["X-CSRF-Token"]).toBe("tok");
    expect(init.headers["X-Draft-Revision"]).toBe("7");
    expect(init.credentials).toBe("include");
  });

  it("maps problem json to ApiError", async () => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({
          type: "about:blank",
          title: "Conflict",
          status: 409,
          code: "stale_draft",
          detail: "data berubah, muat ulang",
          draft_revision: 3,
        }),
        { status: 409, headers: { "content-type": "application/problem+json" } },
      ),
    );
    setCSRFToken("tok");
    let thrown: ApiError | null = null;
    try {
      await api("/api/lamanlabuh", { method: "PUT", body: "{}", draftRevision: 2 });
    } catch (err) {
      thrown = err as ApiError;
    }
    expect(thrown).toBeInstanceOf(ApiError);
    expect(thrown?.status).toBe(409);
    expect(thrown?.code).toBe("stale_draft");
    expect(thrown?.extra.draft_revision).toBe(3);
  });
});
