# DataShadow Status

## Implemented (pushed)
- Pure Rust + Slint desktop scaffold (no TypeScript/Python).
- Local file picker and file info inspection.
- File type detection (magic bytes + extension mismatch).
- Metadata scanner adapter (ExifTool JSON parsing, graceful fallback when missing).
- PDF structural scanner (version/metadata markers, incremental updates, JS, embedded files, annotations, forms, encryption, XMP markers).
- Office scanner (OOXML/ODF metadata, comments, tracked changes, hidden sheets, macros, embedded objects).
- Archive scanner (ZIP/TAR/TGZ bounded listing, path traversal, nested archives, hidden entries, sensitive extensions, high compression ratio signal).
- Image structural scanner (JPEG markers/trailing data, PNG text/eXIf/trailing data).
- Central risk normalization + semantic dedupe + risk-priority ordering.
- Cleaning copy flow (ExifTool `-all=` when available, copy-only fallback with explicit note), SHA-256 before/after, before/after re-analysis comparison.
- JSON, HTML, and CSV report export.

## Tests
- Unit tests added for file type, metadata parsing, PDF markers, office tag extraction, archive heuristics, image markers, cleaning paths/hashes, report path generation.
- Not executed in this environment: MSVC linker (`link.exe`) missing; no toolchain installation performed.

## Known Gaps
- No full PDF/OOXML binary parser; some scanners are marker/heuristic based.
- 7Z deep listing not implemented yet.
- ExifTool-dependent metadata extraction/cleaning requires ExifTool installed on target machine.
- Risk rules are initial (centralized but not exhaustive).
- UI is a functional single-screen foundation, not full multi-page product UX.
- No persistent scan history/database yet.
- No PDF report export yet.