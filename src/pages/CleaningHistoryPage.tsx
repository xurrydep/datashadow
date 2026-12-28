export function CleaningHistoryPage() {
  return (
    <div className="max-w-4xl">
      <div className="rounded-xl border border-white/5 bg-white/[0.02] p-8 shadow-panel">
        <div className="text-xs uppercase tracking-wider text-slate-500 mb-2">Phase 5</div>
        <h2 className="text-lg font-semibold text-slate-100">Temizleme Geçmişi henüz aktif değil</h2>
        <p className="text-sm text-slate-400 mt-3 leading-relaxed max-w-2xl">
          Güvenli metadata temizleme, before/after karşılaştırması ve temizleme kayıtları Phase 5'te
          uygulanacaktır. Orijinal dosya varsayılan olarak korunacak; temizleme yalnızca kopya üzerinde yapılacaktır.
        </p>
      </div>
    </div>
  );
}
