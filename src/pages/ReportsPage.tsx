export function ReportsPage() {
  return (
    <div className="max-w-4xl">
      <div className="rounded-xl border border-white/5 bg-white/[0.02] p-8 shadow-panel">
        <div className="text-xs uppercase tracking-wider text-slate-500 mb-2">Phase 5 / 7</div>
        <h2 className="text-lg font-semibold text-slate-100">Raporlama henüz aktif değil</h2>
        <p className="text-sm text-slate-400 mt-3 leading-relaxed max-w-2xl">
          PDF, JSON, HTML ve CSV rapor dışa aktarma; gerçek bulgu ve temizlik sonuçlarına dayalı olarak
          Phase 5/7 kapsamında eklenecektir. Raporlar yalnızca gerçek analiz verisinden üretilecektir.
        </p>
      </div>
    </div>
  );
}
