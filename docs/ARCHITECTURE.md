# DataShadow — Mimari ve Geliştirme Planı (Phase 1)

## 1. Durum Özeti

Bu belge Phase 1 (Foundation) kapsamını tanımlar. Amaç, tüm ürün özelliklerini aynı anda geliştirmek değil; sağlam, test edilebilir ve genişletilebilir bir iskelet kurmaktır.

**Phase 1 hedefi:** Çalışan bir Tauri 2 masaüstü iskeleti, React+TypeScript arayüz kabuğu, Rust backend komut katmanı ve dosya seçme akışı.

**Phase 1 dışında (bilinçli olarak ertelenen):** Gerçek metadata çıkarımı, ExifTool entegrasyonu, PDF/Office/arsiv derin analizi, risk motoru, temizleme motoru, AI, raporlama.

---

## 2. Mimari İlkeler

- **Local-first:** Analiz ve temizleme yerel çalışır; ağ çağrısı varsayılan olarak yok.
- **Deterministik çekirdek:** Tespitler Rust backend'de doğrulanabilir motorlarla yapılır; AI yalnızca açıklama katmanıdır (opsiyonel, Phase 6).
- **Modüler sınırlar:** Her analiz alanı bağımsız modüldür; ortak sonuç şeması üzerinden UI'ya akar.
- **Güvenli varsayılanlar:** Orijinal dosya değiştirilmez; temizleme kopya üzerinde yapılır.
- **Şeffaf sonuç:** "Bulunamadı" ile "tarandı ama yok" ayrımı korunur; uydurma veri üretilmez.
- **Fail-safe:** Hatalı dosya uygulamayı çökertmez; hata kullanıcıya anlaşılır şekilde raporlanır.

---

## 3. Teknoloji Yığını (Phase 1)

| Katman | Seçim | Not |
|---|---|---|
| Desktop | Tauri 2 | Hafif, Rust backend ile doğal uyum |
| Frontend | React 18 + TypeScript | Tip güvenli UI |
| Bundler | Vite | Hızlı geliştirme |
| Styling | Tailwind CSS | Tutarlı, minimalist dark UI |
| Backend | Rust | Dosya analizi/güvenlik için uygun |
| IPC | Tauri Commands (`invoke`) | Tipli komut sınırı |
| Dialog | `@tauri-apps/plugin-dialog` | Yerel dosya seçme |
| Test (ileride) | Rust `cargo test` + Playwright | Phase 1'de temel birim test altyapısı hazırlanır |

**Bilinçli olarak eklenmeyenler:** State management kütüphanesi (gereksiz), UI kit bağımlılığı, veritabanı (Phase 2'de ihtiyaç doğrulanacak), ExifTool binary (Phase 2).

---

## 4. Dizin Yapısı

```
datashadow/
  docs/
    ARCHITECTURE.md
  src/                          # React frontend
    main.tsx
    App.tsx
    styles/
      index.css
    components/
      Layout.tsx                # Sidebar + content shell
      Sidebar.tsx
      FilePicker.tsx            # Dosya seçme UI
      RiskBadge.tsx             # Risk etiketi (paylaşılan)
    pages/
      DashboardPage.tsx
      NewAnalysisPage.tsx
      RecentScansPage.tsx
      ReportsPage.tsx
      CleaningHistoryPage.tsx
      SettingsPage.tsx
    lib/
      tauri.ts                  # invoke wrapper'ları
    types/
      analysis.ts               # Paylaşılan analiz tipleri
  src-tauri/                    # Rust backend
    Cargo.toml
    tauri.conf.json
    capabilities/
      default.json
    icons/
    src/
      main.rs
      lib.rs                    # Tauri builder + command registration
      commands/
        mod.rs
        file_info.rs            # get_file_info komutu
      models/
        mod.rs
        file_info.rs            # FileInfo / AnalysisResult şeması
      error.rs                  # Merkezi hata tipi
  index.html
  package.json
  vite.config.ts
  tsconfig.json
  tailwind.config.js
  postcss.config.js
```

Bu yapı Phase 2+ modüllerini doğal olarak karşılar:
- `src-tauri/src/scanners/` (metadata, image, pdf, office, archive, hidden)
- `src-tauri/src/risk/`
- `src-tauri/src/cleaning/`
- `src-tauri/src/reporting/`

---

## 5. Veri Modeli (İlk Sözleşme)

Phase 1'de yalnızca temel dosya bilgisi döner; ancak şema Phase 2'ye genişleyecek şekilde tasarlanır.

```ts
type RiskLevel = "critical" | "high" | "medium" | "low" | "info";

interface FileInfo {
  path: string;
  name: string;
  extension: string;
  size_bytes: number;
  mime_hint: string | null;
  modified_at: string | null;
  created_at: string | null;
  readonly: boolean;
}

interface Finding {
  id: string;
  category: string;          // metadata | hidden | document | image | archive
  key: string;               // kaynak alan (örn. exif.gps.latitude)
  label: string;
  value: string;
  location: string;          // dosya içi konum / bölüm
  risk: RiskLevel;
  reason: string;
  impact: string;
  recommendation: string;
  cleanable: boolean;
  source: string;            // tespiti yapan motor
}

interface AnalysisResult {
  schema_version: "1.0";
  file: FileInfo;
  status: "ok" | "partial" | "error";
  findings: Finding[];
  errors: string[];          // kısmi hatalar (çökme yerine)
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}
```

**Not:** Phase 1'de `findings` boş dönebilir; UI bunu "henüz analiz çalıştırılmadı / tarayıcı modülleri Phase 2'de" şeklinde açıklar. Sahte bulgu üretilmez.

---

## 6. Tauri Komut Sözleşmesi (Phase 1)

| Komut | Girdi | Çıktı | Amaç |
|---|---|---|---|
| `get_file_info` | `path: string` | `FileInfo` | Seçilen dosyanın temel bilgilerini güvenli şekilde oku |
| `analyze_file` | `path: string` | `AnalysisResult` | Phase 1'de sadece dosya bilgisi + boş bulgu iskeleti döner; Phase 2'de gerçek tarayıcılar bağlanır |

Hata modeli:
```json
{ "code": "FILE_NOT_FOUND" | "PERMISSION_DENIED" | "UNSUPPORTED" | "INTERNAL", "message": "..." }
```

Güvenlik sınırları (Phase 1'den itibaren):
- Yol normalize edilir; dosya varlığı ve türü kontrol edilir.
- Sadece normal dosyalar kabul edilir (dizin/symlink özel davranışı açıkça reddedilir veya raporlanır).
- Maksimum dosya boyutu sınırı yapılandırılabilir (varsayılan makul limit; Phase 2'de modül bazlı).
- Dosya içeriği çalıştırılmaz.

---

## 7. UI Planı (Phase 1)

Dark-mode öncelikli, minimalist, "forensic dashboard" hissi.

**Sidebar:** Dashboard, New Analysis, Recent Scans, Reports, Cleaning History, Settings.
**New Analysis ekranı (Phase 1 odak):**
- Dosya seç butonu (Tauri dialog)
- Seçilen dosyanın adı/boyutu/türü/konumu
- "Analizi Başlat" butonu (Phase 1'de temel `get_file_info` / iskelet `analyze_file` çağrısı)
- Sonuç alanı: dosya bilgisi kartı + "Analiz motoru Phase 2'de devreye girecek" durum mesajı
- Boş/sahte istatistik yok

**Diğer sayfalar:** Açık "henüz etkin değil / Phase X" durum ekranı; sahte veri yok.

---

## 8. Geliştirme Yol Haritası (Modül Bazlı)

### Phase 1 — Foundation (bu aşama)
- [x] Mimari ve plan
- [ ] Tauri 2 + Vite + React + TS iskeleti
- [ ] Tailwind + temel dark tema
- [ ] Sidebar/layout + sayfa iskeletleri
- [ ] Dosya seçme (Tauri dialog)
- [ ] `get_file_info` Rust komutu
- [ ] `analyze_file` iskelet komutu (boş bulgu, gerçek şema)
- [ ] Temel hata yönetimi
- [ ] Manuel doğrulama kontrol listesi

**Çıkış kriteri:** Uygulama açılır, kullanıcı dosya seçer, dosya bilgisi ekranda görünür, hata durumları çökmeden gösterilir.

### Phase 2 — Core Analysis Engine
- Dosya türü tespiti (magic bytes + uzantı)
- Metadata Scanner (ExifTool entegrasyonu, JSON parse)
- Normalize bulgu modeli
- Rust birim testleri

### Phase 3 — Advanced Forensics
- Image / PDF / Office / Archive / Hidden Content tarayıcıları
- Her modül ayrı test fixture'ları

### Phase 4 — Risk Engine
- Kural tabanlı risk sınıflandırma
- Dedup/merge
- Gerekçe + öneri üretimi

### Phase 5 — Cleaning Engine
- Kopya üzerinde temizlik
- Before/After + SHA-256
- Yeniden analiz doğrulaması

### Phase 6 — AI Integration
- Opsiyonel API key
- Yalnızca kullanıcı onayıyla metadata özeti gönderimi
- Açıklama/özet katmanı

### Phase 7 — Quality & Release
- Test kapsamı, performans, güvenlik denetimi
- Paketleme (Windows öncelik)

---

## 9. Test Stratejisi

**Phase 1:**
- `cargo check` / `cargo test` (Rust model + komut birimleri)
- Manuel UI smoke: uygulama açılışı, dosya seçme, bilgi gösterimi, iptal/hata durumu.
- Bozuk yol / izin yok / çok büyük dosya senaryoları.

**Sonraki fazlar:**
- Her tarayıcı için fixture tabanlı testler (gerçek örnek dosyalar).
- Temizlik sonrası yeniden analiz testi.
- "Bulgu yok" ile "tarayıcı çalışmadı" ayrımı testleri.

---

## 10. Bilinen Kısıtlar (Phase 1)

- Node/npm bu makinede PATH'te görünmüyor; frontend bağımlılık kurulumu ve `npm run tauri dev` çalıştırması kullanıcı ortamında doğrulanmalı.
- Rust toolchain mevcut (`cargo 1.101.0`, `rustc 1.101.0`).
- Phase 1 analiz sonucu gerçek metadata bulgusu içermez; bu bilinçli bir sınırdır.
- İkonlar placeholder'dır (gerçek marka ikonları Phase 7).
- Kalıcı geçmiş/veritabanı yok; Recent Scans/Reports Phase 2+ sonrası gerçek veriyle dolacaktır.

---

## 11. Güvenlik Notları

- Dosya yolları backend'de doğrulanır; frontend string'ine kör güvenilmez.
- Dosya içeriği asla execute edilmez.
- Hata mesajları iç yapıyı sızdırmadan kullanıcıya anlamlı bilgi verir.
- Loglara dosya içeriği veya hassas metadata yazılmayacaktır.
- Gelecek modüller için: arşiv açma limitleri, parser timeout/size limitleri, path traversal koruması zorunlu olacaktır.