import { Card, CardBody, CardHeader } from "../ui/card";

export function CustomSnippet({ snippet, stripped, unmodeled }: { snippet: string; stripped: string[]; unmodeled: string[] }) {
  return (
    <>
      <Card data-testid="import-snippet">
        <CardHeader
          title="Pratinjau panel-custom.conf"
          description="Direktif yang tidak dikelola panel disalin apa adanya; nilai rahasia disembunyikan."
        />
        <CardBody>
          {snippet ? (
            <div className="dns-preview"><pre aria-label="Isi panel-custom.conf">{snippet}</pre></div>
          ) : (
            <div className="empty-state compact">Tidak ada direktif tambahan.</div>
          )}
          {unmodeled.length > 0 && <p>Disalin: {unmodeled.join(", ")}</p>}
        </CardBody>
      </Card>
      <Card data-testid="import-stripped">
        <CardHeader title="Direktif yang dikelola panel" description="Tidak disalin agar tidak ganda di unbound.conf." />
        <CardBody>
          {stripped.length === 0 ? (
            <div className="empty-state compact">Tidak ada direktif yang dibuang.</div>
          ) : (
            <ul>{stripped.map((s, i) => <li key={i}><code>{s}</code></li>)}</ul>
          )}
        </CardBody>
      </Card>
    </>
  );
}
