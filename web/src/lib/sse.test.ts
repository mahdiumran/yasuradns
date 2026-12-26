import { describe, expect, it } from "vitest";
import { createSSEParser, type SSEEvent } from "./sse";

describe("SSE parser", () => {
  it("parses named events, multiline data and ids across chunks", () => {
    const events: SSEEvent[] = [];
    const parser = createSSEParser((ev) => events.push(ev));
    parser.feed("id: 4\nevent: log\ndata: {\"text\":\"ha");
    parser.feed("llo\"}\n\n: ping\n\nevent: done\ndata: line1\ndata: line2\n\n");
    expect(events).toEqual([
      { event: "log", data: "{\"text\":\"hallo\"}", id: "4" },
      { event: "done", data: "line1\nline2", id: undefined },
    ]);
  });

  it("handles CRLF and a trailing event without blank line on flush", () => {
    const events: SSEEvent[] = [];
    const parser = createSSEParser((ev) => events.push(ev));
    parser.feed("event: done\r\ndata: tail\r\n\r\n");
    parser.feed("data: last");
    parser.flush();
    expect(events.map((e) => e.event)).toEqual(["done", "message"]);
    expect(events[1].data).toBe("last");
  });
});
