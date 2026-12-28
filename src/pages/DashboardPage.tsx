import type { PageId } from "../components/Layout";

export function DashboardPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const stats = [
    { label: "Analiz Edilen Dosya", value: "0", note: "Henüz analiz yok" },
    { label: "Bulunan Risk", value: "0", note: "Tarayıcılar Phase 2'de" },
    { label: "Kritik / Yüksek", value: "0 / 0", note: "Gerçek veri bekleniyor" },
    { label: "Temizlenen Dosya", value: "0", note: "Temizleme Phase 5'te" },
  ];

  return (
    <div className="space-y-6 max-w-7xl">
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {stats.map((s) => (
          <div key={s.label} className="rounded-xl border border-white/5 bg-white/[0.02] p-5 shadow-panel">
            <div className="text-xs uppercase tracking-wider text-slate-500">{s.label}</div>
            <div className="mt-3 text-3xl font-semibold text-slate-100">{s.value}</div>
            <div className="mt-2 text-xs text-slate-500">{s.note}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[1.2fr_0.8fr] gap-6">
        <section className="rounded-xl border border-white/5 bg-white/[0.02] p-6 shadow-panel">
          <h2 className="text-lg font-semibold text-slate-100">Başlangıç</h2>
          <p className="text-sm text-slate-400 mt-2 max-w-2xl leading-relaxed">
            DataShadow, dosyalarınızı paylaşmadan önce içerdikleri gizli metadata ve gömülü bilgileri
            ortaya çıkarmak için tasarlanır. Phase 1'de temel iskelet ve dosya seçme akışı hazırdır.
            Gerçek tarama motorları sonraki fazlarda eklenecektir.
          </p>
          <div className="mt-5">
            <button
              onClick={() => onNavigate("new-analysis")}
              className="px-4 py-2.5 rounded-lg bg-teal-400 text-slate-950 font-medium text-sm hover:bg-teal-300 transition-colors"
            >
              Yeni Analiz Başlat
            </button>
          </div>
        </section>

        <section className="rounded-xl border border-white/5 bg-white/[0.02] p-6 shadow-panel">
          <h2 className="text-lg font-semibold text-slate-100">Son Analizler</h2>
          <div className="mt-6 rounded-lg border border-dashed border-white/10 px-4 py-8 text-center text-sm text-slate-500">
            Henüz kayıtlı analiz yok. Bu alan Phase 2'den sonra gerçek verilerle dolacaktır.
          </div>
        </section>
      </div>

      <section className="rounded-xl border border-white/5 bg-white/[0.02] p-6 shadow-panel">
        <h2 className="text-lg font-semibold text-slate-100">Risk Dağılımı</h2>
        <p className="text-sm text-slate-400 mt-1">Critical / High / Medium / Low / Info</p>
        <div className="mt-6 grid grid-cols-2 md:grid-cols-5 gap-3">
          {[
            { label: "Critical", color: "text-red-300" },
            { label: "High", color: "text-orange-300" },
            { label: "Medium", color: "text-yellow-200" },
            { label: "Low", color: "text-blue-300" },
            { label: "Info", color: "text-slate-300" },
          ].map((r) => (
            <div key={r.label} className="rounded-lg bg-base-950/50 border border-white/5 p-4">
              <div className="text-xs text-slate-500">{r.label}</div>
              <div className={`mt-2 text-2xl font-semibold ${r.color}`}>0</div>
            </div>
          ))}
        </div>
        <p className="mt-4 text-xs text-slate-500">
          Gerçek analiz verisi olmadığında sahte grafik veya oran gösterilmez.
        </p>
      </section>
    </div>
  );
}
