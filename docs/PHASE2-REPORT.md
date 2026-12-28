# Phase 2 — Core Analysis Engine Report (In Progress)

## Objective
Add the first real analysis capabilities: file type detection and metadata extraction, with normalized findings and clear error handling.

## Implemented
- `scanners/file_type.rs`: magic-bytes detection + extension fallback + mismatch finding.
- `scanners/metadata.rs`: ExifTool adapter (`-json -n -G1`) with JSON parsing and rule-based finding normalization.
- `scanners/mod.rs`: best-effort scanner orchestration and deduplication.
- `commands/file_info.rs`: `analyze_file` now runs scanners and returns real (non-fabricated) findings when available.
- Graceful fallback when ExifTool is not installed (reported as analysis warning/error, no fake findings).

## Tests Added
- File type detection: JPEG, PDF, extension mismatch, ZIP container.
- Metadata parser: GPS/author extraction, system-noise key filtering.
- File info: basic info, empty path rejection, missing file error.

## Test Results
- Not executed in this environment.
- Reason: Rust toolchain is installed, but MSVC linker (`link.exe`) is missing; Node/npm was not available earlier. No installs were performed.

## Known Gaps
- ExifTool must be installed on the target system for metadata extraction.
- Metadata rule coverage is initial (common GPS/author/device/software/timestamp fields).
- No PDF/Office/Archive/Hidden-content deep scanners yet (Phase 3).
- Risk rules are initial and will be centralized in Phase 4.
- UI is a Phase 1/2 foundation screen; full navigation/actions will be expanded later.

## Next Step
- Add fixture-based tests and broaden metadata rules.
- Implement PDF/Office/Image/Archive/Hidden-content scanners (Phase 3).