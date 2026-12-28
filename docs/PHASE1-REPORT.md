# Phase 1 — Foundation Report

## Objective
Set up the base Tauri 2 desktop scaffold for DataShadow and provide a safe local file-selection and basic file-info flow.

## Architecture
- Frontend: React + TypeScript + Vite + Tailwind (`src/`)
- Backend: Rust + Tauri 2 (`src-tauri/`)
- IPC: `get_file_info`, `analyze_file` commands
- Data model: `FileInfo`, `AnalysisResult`, `Finding`, `AnalysisSummary`
- Details: `docs/ARCHITECTURE.md`

## Implemented
- Project folder structure created.
- Tauri 2 configuration added (`tauri.conf.json`, `capabilities/default.json`, `build.rs`).
- React UI shell added (sidebar + 6 pages).
- New Analysis page wired to file selection (`@tauri-apps/plugin-dialog`) and backend calls.
- Rust path validation, regular-file checks, symlink rejection, basic MIME hinting, and RFC3339 time conversion added.
- `analyze_file` returns a schema-valid skeleton result; it does not fabricate findings.

## Tests
Rust unit tests added (`src-tauri/src/commands/file_info.rs`):
- `reads_basic_file_info`: reads temp file metadata.
- `rejects_empty_path`: rejects empty path input.
- `rejects_missing_file`: returns `FILE_NOT_FOUND` for missing file.
- `analyze_returns_skeleton`: returns a schema-valid skeleton analysis result.

## Test Results
- `cargo check` (src-tauri): **failed (environment/toolchain limitation)**.
  - Cargo dependencies were downloaded (crates.io access worked).
  - Compilation stopped due to missing MSVC linker: `link.exe not found` (Visual Studio Build Tools / C++ toolchain required).
  - This was caused by missing local build tools, not by a code issue.
- `cargo test`: not run (same linker dependency).
- Frontend `npm install/build`: not run (Node/npm not available in PATH).

## Known Gaps / Risks
- Node/npm was not available in this environment; frontend dependency install was not verified.
- MSVC Build Tools missing; required for local Windows builds.
- `analyze_file` does not perform real scanning (Phase 2-3).
- No persistent storage for scan history/reports/cleaning history.
- macOS `.icns` icon not generated (Windows-first scaffold).
- Tauri capability schema is generated during build (`gen/schemas`).

## Next Step (Phase 2)
- File type detection (magic bytes + extension).
- Secure adapter layer for ExifTool integration.
- Metadata scanner: EXIF/XMP/IPTC/ICC/basic filesystem metadata normalization.
- Category-based display of JSON results in UI.
- Fixture-based Rust tests.