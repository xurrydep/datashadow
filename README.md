# DataShadow

**Your Files Reveal More Than You Think.**

DataShadow is a local-first privacy and digital forensics desktop application for inspecting files before sharing them. It is designed to reveal hidden metadata and embedded information that may expose sensitive data.

## Current Status

Implemented:
- Pure Rust desktop app (Slint native UI)
- Local file selection (native dialog)
- File info inspection (size, type hint, timestamps, permissions, SHA-256)
- File type detection (magic bytes + extension mismatch detection)
- Metadata scanner adapter (ExifTool JSON parsing) with graceful fallback when ExifTool is not installed
- Scanners: PDF structure/metadata markers, Office (OOXML/ODF) metadata/comments/tracked changes/hidden sheets/macros/embedded objects, Archive (ZIP/TAR/TGZ) safety checks, Image structure checks, conservative text content scan (emails/URLs)
- Central risk normalization and deduplication
- Cleaning copy flow (all metadata, GPS-only, author-only) with ExifTool when available; copy-only fallback with explicit note
- Before/after re-analysis comparison and comparison JSON
- JSON/HTML/CSV report export
- Local scan history (app data)

Planned / still improving:
- Deeper format-specific parsing and broader fixtures
- More selective cleaning controls
- PDF report export
- Full multi-page UI and persistent history view
- Optional AI explainer (user-provided API key)

## Tech Stack

- **Language:** Rust
- **UI:** Slint (native desktop UI)
- **File dialog:** rfd
- **Metadata engine (optional external tool):** ExifTool

## Build

Prerequisites:
- Rust toolchain (`rustup`)
- Windows: Visual Studio Build Tools (MSVC C++ toolchain)

```bash
cargo run
```

## Tests

```bash
cargo test
```

## Security Principles

- Files are processed locally by default.
- File contents are never executed.
- Original files are not modified by default.
- Missing information is never reported as found.

## Architecture

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).