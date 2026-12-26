import { Badge } from "../ui/badge";
import { Card, CardBody, CardHeader } from "../ui/card";
import { Table } from "../ui/table";
import type { InspectorInspection, InspectorVerdictKey } from "../../lib/types";

const VERDICT: Record<string, { label: string; tone: "success" | "warning" | "critical" | "info" | "neutral" }> = {
  resolved: { label: "Berhasil di-resolve", tone: "success" },
  blocked: { label: "Diblokir", tone: "critical" },
  whitelisted: { label: "Diizinkan whitelist", tone: "success" },
  noanswer: { label: "Tidak ada jawaban", tone: "warning" },
  nxdomain: { label: "Domain tidak ditemukan", tone: "warning" },
  servfail: { label: "Resolver gagal", tone: "critical" },
};

export function InspectorVerdict({ inspection }: { inspection: InspectorInspection }) {
  const verdict = VERDICT[inspection.verdict] ?? { label: inspection.verdict || "Tidak diketahui", tone: "neutral" as const };
  const context = inspection.context;
  return (
    <div className="dns-inspection-result" aria-label={`Hasil inspeksi ${inspection.domain}`}>
      <Card>
        <CardHeader title={`Hasil ${inspection.domain}`} description={`${inspection.results.length} tipe record diperiksa`} action={<Badge tone={verdict.tone}>{verdict.label}</Badge>} />
        <CardBody className="card-body-flush">
          {inspection.results.length === 0 ? <div className="empty-state compact"><p>Tidak ada hasil record.</p></div> : (
            <Table aria-label="Jawaban DNS">
              <thead><tr><th>Tipe</th><th>Nama</th><th>TTL</th><th>Nilai jawaban</th><th>RCODE</th><th>Waktu</th><th>Verdict</th></tr></thead>
              <tbody>
                {inspection.results.map((result, index) => {
                  const item = VERDICT[result.verdict] ?? { label: result.verdict, tone: "neutral" as const };
                  const answers = result.answers.length > 0 ? result.answers : [{ name: "—", type: result.type, ttl: "—", value: result.error || "Tidak ada record" }];
                  return answers.map((answer, answerIndex) => (
                    <tr key={`${result.type}-${answer.name}-${answerIndex}`}>
                      <td><code>{result.type}</code></td><td><code>{answer.name}</code></td><td><code>{answer.ttl}</code></td>
                      <td><code className="dns-answer-value">{answer.value}</code></td><td><code>{result.rcode}</code></td>
                      <td>{answerIndex === 0 ? `${result.elapsed_ms} ms` : ""}</td>
                      <td>{answerIndex === 0 ? <Badge tone={item.tone}>{item.label}</Badge> : ""}</td>
                    </tr>
                  ));
                })}
              </tbody>
            </Table>
          )}
        </CardBody>
      </Card>
      <div className="dns-inspector-grid">
        <Card>
          <CardHeader title="Rantai penjelasan" description="Urutan evaluasi dan jalur jawaban efektif." />
          <CardBody>
            {inspection.explanation.length ? <ol className="dns-explanation">{inspection.explanation.map((step, index) => <li key={`${index}-${step}`}>{step}</li>)}</ol> : <div className="empty-state compact"><p>Penjelasan tidak tersedia.</p></div>}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Konteks konfigurasi" description="Sumber yang mungkin memengaruhi hasil query." />
          <CardBody>
            <dl className="dns-context-grid">
              <div><dt>Whitelist</dt><dd>{context.whitelist_matched ? `Cocok · ${context.whitelist_entry ?? "entri tidak disebutkan"}` : "Tidak cocok"}</dd></div>
              <div><dt>Blacklist lokal</dt><dd>{context.blacklist_matched ? `Cocok · ${context.blacklist_entry ?? "entri tidak disebutkan"}` : "Tidak cocok"}</dd></div>
              <div><dt>CDB</dt><dd>{context.cdb_error ? `Error: ${context.cdb_error}` : !context.cdb_available ? "Tidak tersedia" : context.cdb_hit ? `Cocok · ${context.cdb_match ?? "entri ditemukan"}` : "Tersedia · tidak cocok"}</dd></div>
              <div><dt>Local-data</dt><dd>{context.local_data_matched ? `${context.local_data_names.join(", ")} → ${context.local_data_ip ?? "IP tidak disebutkan"}` : "Tidak cocok"}</dd></div>
              <div><dt>Forwarder</dt><dd>{context.forwarder_matched ? `${context.forwarder_zone ?? "Zone cocok"} → ${context.forwarder_upstreams.join(", ")}` : "Tidak cocok"}</dd></div>
              <div><dt>Recursion</dt><dd>{context.recursion || "Tidak diketahui"}</dd></div>
              <div><dt>Sinkhole</dt><dd>{context.sinkhole_ips.length ? context.sinkhole_ips.join(", ") : "Tidak dikonfigurasi"}</dd></div>
            </dl>
          </CardBody>
        </Card>
      </div>
      <p className="note-row"><span aria-hidden="true">ⓘ</span><span>Semua pemeriksaan DNS dikirim langsung ke resolver lokal <code>127.0.0.1:53</code>; bukan ke resolver sistem.</span></p>
    </div>
  );
}
