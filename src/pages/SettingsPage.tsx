export function SettingsPage() {
  return (
    <div className="max-w-4xl space-y-6">
      <div className="rounded-xl border border-white/5 bg-white/[0.02] p-8 shadow-panel">
        <div className="text-xs uppercase tracking-wider text-slate-500 mb-2">Phase 1</div>
        <h2 className="text-lg font-semibold text-slate-100">Ayarlar</h2>
        <p className="text-sm text-slate-400 mt-3 leading-relaxed max-w-2xl">
          Bu aşamada yapılandırılabilir ayarlar sınırlıdır. Aşağıdaki alanlar ilerleyen fazlarda aktif edilecektir.
        </p>
      </div>

      <div className="rounded-xl border border-white/5 bg-white/[0.02] p-6 shadow-panel space-y-5">
        <SettingRow
          title="Yerel İşleme"
          description="Dosyalar varsayılan olarak yalnızca yerel cihazda işlenir."
          value="Aktif (varsayılan)"
        />
        <SettingRow
          title="AI Risk Açıklayıcı"
          description="Kullanıcının kendi API anahtarıyla isteğe bağlı açıklama üretimi."
          value="Phase 6'da eklenecek"
        />
        <SettingRow
          title="Rapor Formatları"
          description="PDF / JSON / HTML / CSV dışa aktarma seçenekleri."
          value="Phase 5/7'de eklenecek"
        />
        <SettingRow
          title="Dosya Boyutu Limiti"
          description="Büyük dosyalarda güvenli analiz sınırı."
          value="Phase 2'de yapılandırılacak"
        />
      </div>
    </div>
  );
}

function SettingRow({
  title,
  description,
  value,
}: {
  title: string;
  description: string;
  value: string;
}) {
  return (
    <div className="flex items-start justify-between gap-6 py-2 border-b border-white/5 last:border-b-0">
      <div>
        <div className="text-sm font-medium text-slate-200">{title}</div>
        <div className="text-xs text-slate-500 mt-1">{description}</div>
      </div>
      <div className="text-xs text-slate-400 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 whitespace-nowrap">
        {value}
      </div>
    </div>
  );
}
