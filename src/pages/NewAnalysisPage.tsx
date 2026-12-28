import { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { analyzeFile, getFileInfo } from "../lib/tauri";
import type { AnalysisResult, FileInfo } from "../types/analysis";
import { RiskBadge } from "../components/RiskBadge";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[unit]}`;
}

function formatDate(value: string | null): string {
  if (!value) return "Bilinmiyor";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString("tr-TR");
}

function errorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err && typeof err === "object") {
    const maybe = err as { message?: unknown; code?: unknown };
    if (typeof maybe.message === "string") {
      return maybe.code ? `[${String(maybe.code)}] ${maybe.message}` : maybe.message;
    }
  }
  return "Beklenmeyen bir hata oluştu.";
}

export function NewAnalysisPage() {
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [fileInfo, setFileInfo] = useState<FileInfo | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);
  const [loadingInfo, setLoadingInfo] = useState(false);
  const [loadingAnalysis, setLoadingAnalysis] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handlePickFile() {
    setError(null);
    try {
      const selected = await open({
        multiple: false,
        directory: false,
        title: "Analiz edilecek dosyayı seçin",
      });
      if (!selected) return;
      const path = Array.isArray(selected) ? selected[0] : selected;
      if (!path) return;
      setSelectedPath(path);
      setAnalysis(null);
      setLoadingInfo(true);
      const info = await getFileInfo(path);
      setFileInfo(info);
    } catch (err) {
      setFileInfo(null);
      setAnalysis(null);
      setError(
        `${errorMessage(err)} (Dosya seçme Tauri masaüstü ortamında çalışır; tarayıcı önizlemesinde desteklenmeyebilir.)`,
      );
    } finally {
      setLoadingInfo(false);
    }
  }

  async function handleAnalyze() {
    if (!selectedPath) return;
    setError(null);
    setLoadingAnalysis(true);
    try {
      const result = await analyzeFile(selectedPath);
      setAnalysis(result);
      setFileInfo(result.file);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoadingAnalysis(false);
    }
  }

  return (
    <div className="space-y-6 max-w-7xl">
      <div className="grid grid-cols-1 xl:grid-cols-[1.1fr_0.9fr] gap-6">
        <section className="rounded-xl border border-white/5 bg-white/[0.02] p-6 shadow-panel">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold text-slate-100">Dosya Seç</h2>
              <p className="text-sm text-slate-400 mt-1">
                Dosya yerel olarak okunur. Hiçbir içerik dışarı gönderilmez.
              </p>
            </div>
            <span className="text-[11px] px-2 py-1 rounded border border-teal-400/20 text-teal-300 bg-teal-400/5">
              LOCAL ONLY
            </span>
          </div>

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button
              onClick={handlePickFile}
              className="px-4 py-2.5 rounded-lg bg-teal-400 text-slate-950 font-medium text-sm hover:bg-teal-300 transition-colors"
            >
              Dosya Seç
            </button>
            <button
              onClick={handleAnalyze}
              disabled={!selectedPath || loadingAnalysis}
              className="px-4 py-2.5 rounded-lg border border-white/10 text-slate-200 text-sm hover:bg-white/[0.04] disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
            >
              {loadingAnalysis ? "Analiz ediliyor..." : "Analizi Başlat"}
            </button>
            {selectedPath && (
              <span className="text-xs text-slate-500">
                Seçili dosya hazır
              </span>
            )}
          </div>

          <div className="mt-6">
            <div className="text-xs uppercase tracking-wider text-slate-500 mb-2">Seçilen yol</div>
            <div className="rounded-lg bg-base-950 border border-white/5 px-4 py-3 text-sm text-slate-300 font-mono break-all min-h-[48px]">
              {selectedPath ?? "Henüz dosya seçilmedi."}
            </div>
          </div>

          {error && (
            <div className="mt-4 rounded-lg border border-red-500/20 bg-red-500/5 px-4 py-3 text-sm text-red-200">
              {error}
            </div>
          )}

          <div className="mt-6 rounded-lg border border-amber-400/15 bg-amber-400/[0.04] px-4 py-3">
            <div className="text-sm font-medium text-amber-200">Phase 1 kapsamı</div>
            <p className="text-xs text-amber-100/70 mt-1 leading-relaxed">
              Bu aşamada gerçek metadata/forensic tarayıcıları henüz bağlı değil. "Analizi Başlat"
              işlemi dosya bilgisini ve analiz şemasını doğrular; bulgu üretimi Phase 2'de gelecektir.
              Sahte risk veya metadata gösterilmez.
            </p>
          </div>
        </section>

        <section className="rounded-xl border border-white/5 bg-white/[0.02] p-6 shadow-panel">
          <h2 className="text-lg font-semibold text-slate-100">Dosya Bilgisi</h2>
          <p className="text-sm text-slate-400 mt-1">
            Backend tarafından okunan temel dosya meta bilgileri.
          </p>

          {!fileInfo && !loadingInfo && (
            <div className="mt-8 text-sm text-slate-500">
              Dosya seçildiğinde bilgiler burada görünecek.
            </div>
          )}
          {loadingInfo && <div className="mt-8 text-sm text-slate-400">Dosya bilgisi okunuyor...</div>}

          {fileInfo && (
            <dl className="mt-6 space-y-3">
              {[
                ["Ad", fileInfo.name],
                ["Uzantı", fileInfo.extension || "(yok)"],
                ["Boyut", `${formatBytes(fileInfo.size_bytes)} (${fileInfo.size_bytes.toLocaleString("tr-TR")} bayt)`],
                ["MIME (tahmin)", fileInfo.mime_hint ?? "Bilinmiyor"],
                ["Değiştirilme", formatDate(fileInfo.modified_at)],
                ["Oluşturulma", formatDate(fileInfo.created_at)],
                ["Salt okunur", fileInfo.readonly ? "Evet" : "Hayır"],
                ["Yol", fileInfo.path],
              ].map(([label, value]) => (
                <div key={label} className="grid grid-cols-[140px_1fr] gap-3 text-sm">
                  <dt className="text-slate-500">{label}</dt>
                  <dd className="text-slate-200 break-all font-mono text-[13px]">{value}</dd>
                </div>
              ))}
            </dl>
          )}
        </section>
      </div>

      <section className="rounded-xl border border-white/5 bg-white/[0.02] p-6 shadow-panel">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">Analiz Sonucu</h2>
            <p className="text-sm text-slate-400 mt-1">
              Bulgular, risk seviyeleri ve teknik ayrıntılar burada listelenecek.
            </p>
          </div>
          {analysis && (
            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-500">Durum:</span>
              <span className="px-2 py-1 rounded border border-white/10 text-slate-200 bg-white/[0.03]">
                {analysis.status.toUpperCase()}
              </span>
              <span className="text-slate-500">Şema:</span>
              <span className="text-slate-300 font-mono">{analysis.schema_version}</span>
            </div>
          )}
        </div>

        {!analysis && (
          <div className="mt-8 rounded-lg border border-dashed border-white/10 px-6 py-10 text-center">
            <div className="text-slate-300 font-medium">Henüz analiz çalıştırılmadı</div>
            <p className="text-sm text-slate-500 mt-2 max-w-xl mx-auto">
              Bir dosya seçip "Analizi Başlat" düğmesine basın. Phase 2'de metadata, görsel, PDF,
              Office ve arşiv tarayıcıları bu alana gerçek bulgular üretecek.
            </p>
          </div>
        )}

        {analysis && (
          <div className="mt-6 space-y-6">
            <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
              {[
                { label: "Toplam", value: analysis.summary.total, tone: "text-slate-100" },
                { label: "Critical", value: analysis.summary.critical, tone: "text-red-300" },
                { label: "High", value: analysis.summary.high, tone: "text-orange-300" },
                { label: "Medium", value: analysis.summary.medium, tone: "text-yellow-200" },
                { label: "Low", value: analysis.summary.low, tone: "text-blue-300" },
                { label: "Info", value: analysis.summary.info, tone: "text-slate-300" },
              ].map((item) => (
                <div key={item.label} className="rounded-lg border border-white/5 bg-base-950/60 p-4">
                  <div className="text-[11px] uppercase tracking-wider text-slate-500">{item.label}</div>
                  <div className={`mt-2 text-2xl font-semibold ${item.tone}`}>{item.value}</div>
                </div>
              ))}
            </div>

            {analysis.errors.length > 0 && (
              <div className="rounded-lg border border-red-500/20 bg-red-500/5 p-4">
                <div className="text-sm font-medium text-red-200">Analiz uyarıları/hataları</div>
                <ul className="mt-2 space-y-1 text-sm text-red-100/80 list-disc pl-5">
                  {analysis.errors.map((e, i) => (
                    <li key={i}>{e}</li>
                  ))}
                </ul>
              </div>
            )}

            {analysis.findings.length === 0 ? (
              <div className="rounded-lg border border-white/5 bg-base-950/40 px-5 py-5 text-sm text-slate-400">
                <span className="text-slate-200 font-medium">Bulgu yok.</span>{" "}
                Bu, "dosya güvenli" anlamına gelmez; Phase 1'de gerçek tarayıcı modülleri henüz çalışmadığı
                için metadata/forensic bulgusu üretilmedi. Tarayıcılar Phase 2-3'te eklenecektir.
              </div>
            ) : (
              <div className="overflow-auto rounded-lg border border-white/5">
                <table className="w-full text-sm">
                  <thead className="bg-white/[0.03] text-slate-400">
                    <tr>
                      <th className="text-left px-4 py-3 font-medium">Risk</th>
                      <th className="text-left px-4 py-3 font-medium">Kategori</th>
                      <th className="text-left px-4 py-3 font-medium">Bulgu</th>
                      <th className="text-left px-4 py-3 font-medium">Değer</th>
                      <th className="text-left px-4 py-3 font-medium">Kaynak</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.findings.map((f) => (
                      <tr key={f.id} className="border-t border-white/5 align-top">
                        <td className="px-4 py-3"><RiskBadge level={f.risk} /></td>
                        <td className="px-4 py-3 text-slate-300">{f.category}</td>
                        <td className="px-4 py-3 text-slate-200">
                          <div>{f.label}</div>
                          <div className="text-xs text-slate-500 mt-1">{f.reason}</div>
                        </td>
                        <td className="px-4 py-3 text-slate-300 font-mono text-xs break-all">{f.value}</td>
                        <td className="px-4 py-3 text-slate-500 font-mono text-xs">{f.source}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
