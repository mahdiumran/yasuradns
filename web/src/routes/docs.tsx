import { useMemo, useState } from "react";
import { marked } from "marked";
import { Search } from "lucide-react";
import { Card, CardBody } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";
import { useDocs } from "../lib/queries";

export interface DocSection {
  id: string;
  title: string;
  text: string;
  html: string;
}

/** Splits the guide at its "##" headings; text before the first one is the introduction. */
export function parseSections(markdown: string): DocSection[] {
  const groups: { title: string; raw: string }[] = [{ title: "Pengantar", raw: "" }];
  for (const token of marked.lexer(markdown)) {
    if (token.type === "heading" && token.depth === 1) continue;
    if (token.type === "heading" && token.depth === 2) groups.push({ title: token.text, raw: "" });
    else groups[groups.length - 1].raw += token.raw;
  }
  return groups
    .filter((g) => g.raw.trim())
    .map((g, i) => ({ id: `doc-${i}`, title: g.title, text: `${g.title}\n${g.raw}`.toLowerCase(), html: marked.parse(g.raw, { async: false }) }));
}

export function DocsPage() {
  const query = useDocs();
  const [search, setSearch] = useState("");
  const sections = useMemo(() => parseSections(query.data?.markdown ?? ""), [query.data]);
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const shown = sections.filter((s) => words.every((w) => s.text.includes(w)));

  return (
    <div className="page-stack docs-page">
      <div className="page-header">
        <div>
          <p className="eyebrow">Sistem</p>
          <h1>Dokumentasi</h1>
          <p className="page-description">Panduan memakai panel sehari-hari.</p>
        </div>
      </div>
      {query.isLoading ? (
        <Spinner label="Memuat dokumentasi..." />
      ) : query.isError ? (
        <div className="alert alert-critical" role="alert">Gagal memuat dokumentasi: {(query.error as Error).message}</div>
      ) : (
        <div className="docs-layout">
          <aside className="docs-side">
            <div className="input-with-icon protection-search">
              <Search size={16} aria-hidden="true" />
              <Input aria-label="Cari di dokumentasi" placeholder="Cari, mis. whitelist" value={search} onChange={(e) => setSearch(e.target.value)} />
            </div>
            <nav className="docs-toc" aria-label="Daftar isi">
              {shown.map((s) => (
                <button key={s.id} type="button" onClick={() => document.getElementById(s.id)?.scrollIntoView({ behavior: "smooth" })}>
                  {s.title}
                </button>
              ))}
            </nav>
          </aside>
          <div className="page-stack docs-content" tabIndex={0} role="region" aria-label="Isi panduan">
            {shown.length === 0 && <div className="empty-state"><strong>Tidak ada bagian yang cocok.</strong><p>Coba kata kunci lain.</p></div>}
            {shown.map((s) => (
              <section key={s.id} id={s.id} aria-labelledby={`${s.id}-title`}>
                <Card>
                  <CardBody>
                    <h2 id={`${s.id}-title`} className="docs-title">{s.title}</h2>
                    {/* Trusted: our own guide, embedded in the binary; never user input. */}
                    <div className="docs-body" dangerouslySetInnerHTML={{ __html: s.html }} />
                  </CardBody>
                </Card>
              </section>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
