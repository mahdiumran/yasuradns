import { Badge } from "../ui/badge";
import type { FileDiff } from "../../lib/types";

export type DiffLineKind = "add" | "remove" | "context" | "header" | "hunk" | "meta";

export interface ParsedDiffLine {
  kind: DiffLineKind;
  prefix: string;
  text: string;
  lineNo?: number;
}

export function parsePatchLines(patch: string): ParsedDiffLine[] {
  const out: ParsedDiffLine[] = [];
  let oldNo = 0;
  let newNo = 0;
  for (const raw of patch.replace(/\r\n/g, "\n").split("\n")) {
    if (raw === "") continue;
    if (raw.startsWith("--- ") || raw.startsWith("+++ ")) {
      out.push({ kind: "header", prefix: raw.slice(0, 1), text: raw.slice(1) });
      continue;
    }
    if (raw.startsWith("@@")) {
      const m = /@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
      if (m) {
        oldNo = Number(m[1]);
        newNo = Number(m[2]);
      }
      out.push({ kind: "hunk", prefix: "", text: raw });
      continue;
    }
    if (raw.startsWith("diff ") || raw.startsWith("index ")) {
      out.push({ kind: "meta", prefix: "", text: raw });
      continue;
    }
    const prefix = raw[0];
    const text = raw.slice(1);
    if (prefix === "+") {
      out.push({ kind: "add", prefix: "+", text, lineNo: newNo });
      newNo += 1;
    } else if (prefix === "-") {
      out.push({ kind: "remove", prefix: "-", text, lineNo: oldNo });
      oldNo += 1;
    } else if (prefix === " ") {
      out.push({ kind: "context", prefix: " ", text, lineNo: newNo });
      oldNo += 1;
      newNo += 1;
    } else {
      out.push({ kind: "meta", prefix: "", text: raw });
    }
  }
  return out;
}

const statusLabel: Record<string, string> = {
  added: "baru",
  removed: "dihapus",
  changed: "diubah",
  unchanged: "tetap",
};

export function DiffView({ files }: { files: FileDiff[] }) {
  const changed = files.filter((f) => f.status !== "unchanged");
  if (changed.length === 0) {
    return <div className="empty-state compact">Tidak ada perubahan pada konfigurasi.</div>;
  }
  return (
    <div className="diff-files">
      {changed.map((file) => (
        <section className="diff-file" key={file.path}>
          <div className="diff-file-header">
            <code className="diff-file-path">{file.path}</code>
            <div className="diff-file-meta">
              <Badge tone={file.status === "added" ? "success" : file.status === "removed" ? "critical" : "info"}>
                {statusLabel[file.status] ?? file.status}
              </Badge>
              {file.added > 0 && <span className="diff-stat add">+{file.added}</span>}
              {file.removed > 0 && <span className="diff-stat remove">−{file.removed}</span>}
            </div>
          </div>
          {file.patch && (
            <div className="diff-block" role="figure" aria-label={`Diff ${file.path}`}>
              {parsePatchLines(file.patch).map((line, idx) => (
                <div
                  key={`${idx}-${line.kind}-${line.text.slice(0, 16)}`}
                  className={`diff-line diff-line-${line.kind}`}
                  data-diff-line={line.kind}
                >
                  <span className="diff-lineno" aria-hidden="true">
                    {line.lineNo ?? ""}
                  </span>
                  <code className="diff-content">
                    {line.kind === "add" && <span className="diff-prefix">+</span>}
                    {line.kind === "remove" && <span className="diff-prefix">-</span>}
                    {line.text}
                  </code>
                </div>
              ))}
            </div>
          )}
        </section>
      ))}
    </div>
  );
}
