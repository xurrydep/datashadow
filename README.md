# DataShadow

**Your Files Reveal More Than You Think.**

DataShadow, dosyaları paylaşmadan önce içerdikleri metadata ve gizli içerikleri yerel olarak analiz etmeyi amaçlayan bir gizlilik/forensic masaüstü uygulamasıdır.

## Phase 1 (Foundation) Durumu

Bu repoda Phase 1 iskeleti bulunur:

- Tauri 2 + React + TypeScript + Vite + Tailwind iskeleti
- Dark-mode öncelikli temel arayüz (Dashboard, Yeni Analiz, Son Taramalar, Raporlar, Temizleme, Ayarlar)
- Tauri dialog ile dosya seçme akışı
- Rust backend `get_file_info` komutu (dosya meta bilgisi)
- Rust backend `analyze_file` iskelet komutu (gerçek tarayıcılar Phase 2'de)
- Merkezi hata modeli ve temel güvenlik kontrolleri

> Not: Phase 1'de gerçek metadata/forensic bulgusu üretilmez. Sahte bulgu gösterilmez.

## Gereksinimler

- Node.js + npm
- Rust toolchain (`rustup`)
- Windows için Visual Studio Build Tools (MSVC linker)
- Tauri 2 gereksinimleri: https://tauri.app/start/prerequisites/

## Çalıştırma

```bash
npm install
npm run tauri dev
```

## Rust kontrolü

```bash
cd src-tauri
cargo check
cargo test
```

## Mimari

Detaylı mimari ve yol haritası: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## Güvenlik İlkesi

- Dosyalar varsayılan olarak yerel işlenir.
- Dosya içeriği çalıştırılmaz.
- Orijinal dosya temizleme akışında (Phase 5) varsayılan olarak değiştirilmez.
- Bulunamayan bilgi "varmış gibi" gösterilmez.
