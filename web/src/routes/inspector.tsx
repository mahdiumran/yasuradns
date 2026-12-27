import { useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import { useDeleteInspectorFavorite, useInspectorFavorites, useSaveInspectorFavorite } from "../lib/queries";
import { INSPECTOR_TYPES, type InspectorFavorite, type InspectorInspection, type InspectorRecordType } from "../lib/types";
import { useAuth } from "../lib/auth";
import { InspectorVerdict } from "../components/dns/InspectorVerdict";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardBody, CardHeader } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Spinner } from "../components/ui/spinner";

interface RecentCheck { domain: string; types: InspectorRecordType[]; verdict: string; checkedAt: string; }

export function InspectorPage() {
  const favoritesQuery = useInspectorFavorites();
  const saveFavorite = useSaveInspectorFavorite();
  const deleteFavorite = useDeleteInspectorFavorite();
  const { user } = useAuth();
  const readOnly = user?.role === "viewer";
  const [domain, setDomain] = useState("");
  const [types, setTypes] = useState<InspectorRecordType[]>(["A", "AAAA"]);
  const [inspection, setInspection] = useState<InspectorInspection | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [favoriteError, setFavoriteError] = useState("");
  const [recent, setRecent] = useState<RecentCheck[]>([]);
  const [selectedFavorite, setSelectedFavorite] = useState<InspectorFavorite | null>(null);
  const favorites = favoritesQuery.data?.favorites ?? [];
  const [favoritesError, setFavoritesError] = useState("");

  useEffect(() => {
    if (favoritesQuery.isError) setFavoritesError("Favorit belum dapat dimuat. Anda tetap dapat menjalankan inspeksi DNS.");
  }, [favoritesQuery.isError]);

  useEffect(() => {
    try {
      const stored = sessionStorage.getItem("yasuradns.inspector.recent");
      if (stored) setRecent(JSON.parse(stored) as RecentCheck[]);
    } catch { setRecent([]); }
  }, []);

  const inspect = async (inputDomain = domain, inputTypes = types) => {
    const value = inputDomain.trim();
    if (!value || inputTypes.length === 0) return;
    setBusy(true); setError(""); setInspection(null);
    try {
      const data = await api<InspectorInspection>("/api/inspector", {
        method: "POST",
        body: JSON.stringify({ domain: value, types: inputTypes }),
      });
      setInspection(data);
      const item: RecentCheck = { domain: data.domain, types: inputTypes, verdict: data.verdict, checkedAt: new Date().toISOString() };
      setRecent((current) => {
        const next = [item, ...current.filter((entry) => !(entry.domain === item.domain && entry.types.join(",") === item.types.join(",")))].slice(0, 8);
        try { sessionStorage.setItem("yasuradns.inspector.recent", JSON.stringify(next)); } catch { /* session history is best-effort */ }
        return next;
      });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : err instanceof Error ? err.message : "Pemeriksaan DNS gagal");
    } finally { setBusy(false); }
  };
  const toggleType = (type: InspectorRecordType) => setTypes((current) => current.includes(type) ? current.filter((item) => item !== type) : [...current, type]);
  const allTypes = () => setTypes([...INSPECTOR_TYPES]);
  const saveCurrentFavorite = async () => {
    if (!inspection || readOnly) return;
    setFavoriteError("");
    try {
      const rrtype = types.length === 1 ? types[0] : "ANY";
      await saveFavorite.mutateAsync({ domain: inspection.domain, rrtype });
    } catch (err) { setFavoriteError(err instanceof Error ? err.message : "Gagal menyimpan favorit"); }
  };
  const removeFavorite = async (favorite: InspectorFavorite) => {
    setFavoriteError("");
    try { await deleteFavorite.mutateAsync(favorite.id); if (selectedFavorite?.id === favorite.id) setSelectedFavorite(null); }
    catch (err) { setFavoriteError(err instanceof Error ? err.message : "Gagal menghapus favorit"); }
  };
  const loadFavorite = (favorite: InspectorFavorite) => {
    const favoriteTypes = favorite.rrtype === "ANY" ? [...INSPECTOR_TYPES] : [favorite.rrtype as InspectorRecordType];
    setDomain(favorite.domain); setTypes(favoriteTypes); setSelectedFavorite(favorite); void inspect(favorite.domain, favoriteTypes);
  };
  const loadRecent = (item: RecentCheck) => { setDomain(item.domain); setTypes(item.types); void inspect(item.domain, item.types); };
  const saveDisabled = readOnly || !inspection || saveFavorite.isPending;

  return (
    <div className="page-stack">
      <div className="page-header"><div><p className="eyebrow">Monitor</p><h1>DNS Inspector</h1><p className="page-description">Periksa jawaban DNS, klasifikasi, dan sumber konfigurasi yang mungkin memengaruhinya.</p></div><Badge tone={readOnly ? "neutral" : "info"}>{readOnly ? "Hanya baca" : "Resolver lokal · 127.0.0.1:53"}</Badge></div>
      <Card><CardHeader title="Periksa domain" description="Query dikirim ke resolver lokal 127.0.0.1:53, tidak menggunakan resolver sistem." /><CardBody>
        <form className="inspector-form" onSubmit={(event) => { event.preventDefault(); void inspect(); }}><div className="inspector-domain-field"><label className="label" htmlFor="inspector-domain">Domain</label><Input id="inspector-domain" mono placeholder="mis. ads.example.id" value={domain} disabled={busy} onChange={(event) => setDomain(event.target.value)} /></div><Button type="submit" variant="primary" disabled={!domain.trim() || types.length === 0 || busy} loading={busy}>Periksa DNS</Button><Button type="button" onClick={allTypes} disabled={busy}>Uji semua tipe</Button></form>
        <fieldset className="inspector-type-fieldset"><legend className="label">Tipe record</legend><div className="inspector-type-grid">{INSPECTOR_TYPES.map((type) => <label className="checkbox-row inspector-type-option" key={type}><input type="checkbox" checked={types.includes(type)} disabled={busy} onChange={() => toggleType(type)} /><span>{type}</span></label>)}</div></fieldset>
        {types.length === 0 && <div className="field-error" role="alert">Pilih minimal satu tipe record.</div>}
        {error && <div className="alert alert-critical" role="alert">{error}</div>}
        {busy && <Spinner label="Mengirim query ke resolver lokal..." />}
      </CardBody></Card>
      {inspection ? <><InspectorVerdict inspection={inspection} /><div className="inspector-save-favorite"><Button onClick={() => void saveCurrentFavorite()} disabled={saveDisabled} loading={saveFavorite.isPending}>Simpan favorit</Button><span className="hint">Favorit menyimpan domain dan satu tipe aktif; jika beberapa tipe dipilih, disimpan sebagai ANY.</span></div></> : !busy && !error && <div className="empty-state compact"><p>Masukkan domain lalu pilih tipe record untuk memulai inspeksi.</p></div>}
      {favoriteError && <div className="alert alert-critical" role="alert">{favoriteError}</div>}
      <div className="inspector-history-grid">
        <Card><CardHeader title="Pemeriksaan terbaru" description="Riwayat lokal sesi ini; tidak dikirim ke server." /><CardBody>
          {recent.length === 0 ? <div className="empty-state compact"><p>Belum ada pemeriksaan pada sesi ini.</p></div> : <ul className="inspector-history-list">{recent.map((item) => <li key={`${item.domain}-${item.types.join(",")}-${item.checkedAt}`}><button type="button" className="inspector-history-button" onClick={() => loadRecent(item)}><code>{item.domain}</code><span>{item.types.join(", ")}</span></button><Badge tone={item.verdict === "blocked" || item.verdict === "servfail" ? "critical" : "neutral"}>{item.verdict}</Badge></li>)}</ul>}
        </CardBody></Card>
        <Card><CardHeader title="Favorit" description="Domain dan tipe query yang sering diperiksa." /><CardBody>
          {favoritesQuery.isLoading ? <Spinner label="Memuat favorit..." /> : favoritesQuery.isError ? <div className="alert alert-critical" role="alert">Gagal memuat favorit: {(favoritesQuery.error as Error).message}</div> : favorites.length === 0 ? <div className="empty-state compact"><p>Belum ada favorit.</p><span className="hint">Simpan hasil inspeksi agar mudah dijalankan kembali.</span></div> : <ul className="inspector-history-list">{favorites.map((favorite) => <li key={favorite.id}><button type="button" className={`inspector-history-button${selectedFavorite?.id === favorite.id ? " selected" : ""}`} onClick={() => loadFavorite(favorite)}><code>{favorite.domain}</code><span>Record type {favorite.rrtype}</span></button><Button size="sm" variant="danger" disabled={deleteFavorite.isPending} onClick={() => void removeFavorite(favorite)}>Hapus</Button></li>)}</ul>}
        </CardBody></Card>
      </div>
    </div>
  );
}
