# DataShadow Status

## Implemented (pushed)
- Pure Rust + Slint desktop scaffold (no TypeScript/Python).
- Local file picker and file info inspection.
- File type detection (magic bytes + extension mismatch).
- Metadata scanner adapter (ExifTool JSON parsing, graceful fallback when missing).
- PDF structural scanner (version/metadata markers, incremental updates, JS, embedded files, annotations, forms, encryption, signatures, redaction/layer markers, XMP markers).
- Office scanner (OOXML/ODF metadata, comments/comment authors, tracked changes, hidden sheets, macros, embedded objects).
- Archive scanner (ZIP/TAR/TGZ bounded listing, path traversal, nested archives, hidden entries, sensitive extensions, high compression ratio signal; 7Z/RAR detected but deep listing limited).
- Image structural scanner (JPEG markers/trailing data, PNG text/eXIf/trailing data).
- Conservative text content scanner (potential emails/URLs).
- Central risk normalization + semantic dedupe + risk-priority ordering.
- Cleaning copy flow (all metadata, GPS-only, author-only) with ExifTool when available; copy-only fallback with explicit note.
- Before/after re-analysis comparison and comparison JSON.
- JSON, HTML, CSV, and basic PDF report export.
- Local scan history (app data) + UI history panel.
- Basic multi-page navigation (Dashboard/History/Reports/Settings views).
- Optional AI explainer module (disabled by default; uses local config and user-provided API key; sends metadata summary only).

## Tests
- Unit tests added for file type, metadata parsing, PDF markers, office tag extraction, archive heuristics, image markers, text extraction, cleaning paths/hashes, report path generation.
- Not executed in this environment: MSVC linker (`link.exe`) missing; no toolchain installation performed.

## Known Gaps
- No full PDF/OOXML binary parser; some scanners are marker/heuristic based.
- 7Z/RAR deep listing not implemented.
- ExifTool-dependent metadata extraction/cleaning requires ExifTool installed on target machine.
- Risk rules are initial (centralized but not exhaustive).
- UI is functional but still a single-window lightweight UX (not full product navigation/workflows).
- PDF export is basic text layout (not rich formatted report).
- Packaging/signing not fully automated/verified in this environment.