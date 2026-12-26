export interface SSEEvent {
  event: string;
  data: string;
  id?: string;
}

export function createSSEParser(onEvent: (ev: SSEEvent) => void) {
  let buffer = "";
  let eventName = "message";
  let dataLines: string[] = [];
  let id: string | undefined;

  function dispatch() {
    if (dataLines.length > 0) {
      onEvent({ event: eventName, data: dataLines.join("\n"), id });
    }
    eventName = "message";
    dataLines = [];
    id = undefined;
  }

  function feed(chunk: string) {
    buffer += chunk.replace(/\r\n/g, "\n");
    let idx: number;
    while ((idx = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 1);
      if (line === "") {
        dispatch();
        continue;
      }
      if (line.startsWith(":")) continue;
      const colon = line.indexOf(":");
      const field = colon === -1 ? line : line.slice(0, colon);
      let value = colon === -1 ? "" : line.slice(colon + 1);
      if (value.startsWith(" ")) value = value.slice(1);
      if (field === "event") eventName = value;
      else if (field === "data") dataLines.push(value);
      else if (field === "id") id = value;
    }
  }

  return {
    feed,
    flush() {
      if (buffer.trim() !== "") {
        const rest = buffer + "\n\n";
        buffer = "";
        feed(rest);
      } else {
        buffer = "";
        dispatch();
      }
    },
  };
}

export interface StreamHandlers {
  onEvent: (ev: SSEEvent) => void;
  onError?: (err: unknown) => void;
  onClose?: () => void;
  signal?: AbortSignal;
}

/**
 * Read a text/event-stream response using fetch so cookies and CSRF headers
 * behave exactly like every other API call (proxied through nginx included).
 */
export async function streamSSE(url: string, handlers: StreamHandlers): Promise<void> {
  const parser = createSSEParser(handlers.onEvent);
  try {
    const res = await fetch(url, {
      credentials: "include",
      headers: { Accept: "text/event-stream" },
      signal: handlers.signal,
    });
    if (!res.ok || !res.body) {
      let detail = `Gagal membuka stream (${res.status})`;
      try {
        const body = await res.json();
        detail = body?.detail ?? body?.code ?? detail;
      } catch {
        // keep default
      }
      handlers.onError?.(new Error(detail));
      return;
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      parser.feed(decoder.decode(value, { stream: true }));
    }
    parser.feed(decoder.decode());
    parser.flush();
  } catch (err) {
    if ((err as { name?: string })?.name !== "AbortError") {
      handlers.onError?.(err);
    }
  } finally {
    handlers.onClose?.();
  }
}
