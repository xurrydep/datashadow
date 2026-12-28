# Phase 1 — Foundation Raporu

## Amaç
Tauri 2 tabanlı, yerel çalışan DataShadow masaüstü uygulamasının temel iskeletini kurmak; dosya seçme ve temel dosya bilgisi akışını güvenli bir şekilde çalıştırılabilir hale getirmek.

## Mimari
- Frontend: React + TypeScript + Vite + Tailwind (`src/`)
- Backend: Rust + Tauri 2 (`src-tauri/`)
- IPC: `get_file_info`, `analyze_file` komutları
- Veri modeli: `FileInfo`, `AnalysisResult`, `Finding`, `AnalysisSummary`
- Detay: `docs/ARCHITECTURE.md`

## Uygulananlar
- Proje klasör yapısı oluşturuldu.
- Tauri 2 yapılandırması (`tauri.conf.json`, `capabilities/default.json`, `build.rs`) eklendi.
- React arayüz kabuğu (sidebar + 6 sayfa) eklendi.
- Yeni Analiz ekranında dosya seçme (`@tauri-apps/plugin-dialog`) ve backend çağrısı bağlandı.
- Rust tarafında yol doğrulama, normal dosya kontrolü, symlink reddi, temel MIME tahmini ve RFC3339 zaman dönüşümü eklendi.
- `analyze_file` Phase 1 iskelet sonucunu döner: gerçek bulgu üretmez, sahte veri eklemez.

## Testler
Eklenen Rust birim testleri (`src-tauri/src/commands/file_info.rs`):
- `reads_basic_file_info`: temp dosya meta bilgisi okunuyor.
- `rejects_empty_path`: boş yol reddediliyor.
- `rejects_missing_file`: olmayan dosya için `FILE_NOT_FOUND` dönüyor.
- `analyze_returns_skeleton`: analiz iskeleti boş bulgu + şema ile dönüyor.

## Test Sonuçları
- `cargo check` (src-tauri): **başarısız (ortam/toolchain eksikliği)**.
  - Cargo bağımlılıkları indirildi (crates.io erişimi çalıştı).
  - Derleme MSVC linker eksikliği nedeniyle durdu: `link.exe not found` (Visual Studio Build Tools / C++ toolchain gerekli).
  - Bu hata koddan değil, makinedeki derleyici araç zinciri eksikliğinden kaynaklandı.
- `cargo test`: çalıştırılmadı (aynı linker bağımlılığı nedeniyle).
- Frontend `npm install/build`: çalıştırılmadı (Node/npm PATH'te bulunamadı).

## Bilinen Eksiklikler / Riskler
- Node/npm bu ortamda görünmüyor; frontend bağımlılık kurulumu doğrulanmadı.
- MSVC Build Tools eksik; Windows üzerinde yerel derleme için gerekli.
- `analyze_file` gerçek tarama yapmıyor (Phase 2-3).
- Son taramalar/raporlar/temizleme geçmişi için kalıcı depolama yok.
- macOS `.icns` ikonu üretilmedi (Windows öncelikli iskelet).
- Tauri capability şeması `gen/schemas` build sırasında üretilecek.

## Sonraki Adım (Phase 2)
- Dosya türü tespiti (magic bytes + uzantı).
- ExifTool entegrasyonu için güvenli adapter katmanı.
- Metadata Scanner: EXIF/XMP/IPTC/ICC/temel dosya sistemi metadata normalizasyonu.
- JSON sonuçların UI'da kategori bazlı gösterimi.
- Fixture tabanlı Rust testleri.