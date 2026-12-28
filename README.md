# DataShadow

**Your Files Reveal More Than You Think.**

DataShadow is a local-first privacy and digital forensics desktop application for inspecting files before sharing them. It is designed to reveal hidden metadata and embedded information that may expose sensitive data.

## Current Status (Phase 2 in progress)

Implemented foundation:
- Pure Rust desktop app (Slint UI)
- Local file selection (native dialog)
- File info inspection (size, type hint, timestamps, permissions)
- File type detection (magic bytes + extension mismatch detection)
- Metadata scanner adapter (ExifTool JSON parsing) with graceful fallback when ExifTool is not installed
- Normalized finding model with risk levels and summary
- No fake findings

Planned next:
- Deeper metadata normalization and more scanner modules (PDF/Office/Image/Archive/Hidden content)
- Risk engine refinement
- Secure cleaning engine and before/after verification
- Reporting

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