# DataShadow — Architecture and Development Plan

## 1. Status Summary

DataShadow is a local-first file privacy and forensics desktop application. The project is built in **Rust** with a native **Slint** UI (no TypeScript/Python runtime).

**Current goal:** Build a solid foundation, then add analysis modules incrementally with tests and verifiable outputs.

**Implemented so far (Phase 1/2 foundation):**
- Pure Rust + Slint desktop scaffold
- Native file picker and local file info inspection
- File type detection (magic bytes + extension)
- Metadata scanner adapter (ExifTool JSON parsing) with graceful fallback
- Normalized finding/result schema

---

## 2. Architecture Principles

- **Local-first:** Analysis and cleaning run locally; no network calls by default.
- **Deterministic core:** Findings are produced by verifiable Rust engines; AI is only an explanation layer (optional, Phase 6).
- **Modular boundaries:** Each analysis area is an independent module; results flow to the UI through a shared schema.
- **Safe defaults:** Original files are never modified; cleaning operates on a copy.
- **Transparent results:** "Not found" and "not scanned" are never conflated; no fabricated data.
- **Fail-safe:** Malformed files must not crash the app; errors are reported clearly.

---

## 3. Tech Stack

| Layer | Choice | Notes |
|---|---|---|
| Language | Rust | Core logic, safety, single-language codebase |
| UI | Slint | Native desktop UI |
| File dialog | rfd | Native open-file dialog |
| Metadata extraction | ExifTool (external, optional) | Adapter parses JSON output; missing tool is reported clearly |
| Serialization | serde / serde_json | Stable result schema |
| Time | chrono | RFC3339 timestamps |

---

## 4. Directory Structure

```text
datashadow/
  docs/
    ARCHITECTURE.md
    PHASE1-REPORT.md
  ui/
    app.slint                  # Native UI
  src/
    main.rs                    # UI wiring
    error.rs                   # Centralized error type
    commands/
      file_info.rs             # File info + analysis entry points
    models/
      file_info.rs             # FileInfo / Finding / AnalysisResult schema
    scanners/
      mod.rs                   # Scanner orchestration
      file_type.rs             # Magic bytes + extension detection
      metadata.rs              # ExifTool adapter + normalization
  build.rs
  Cargo.toml
```

Planned modules:
- `src/scanners/image.rs`, `pdf.rs`, `office.rs`, `archive.rs`, `hidden.rs`
- `src/risk/`
- `src/cleaning/`
- `src/reporting/`

---

## 5. Data Model

```rust
RiskLevel: critical | high | medium | low | info
AnalysisStatus: ok | partial | error

FileInfo { path, name, extension, size_bytes, mime_hint, modified_at, created_at, readonly }
Finding { id, category, key, label, value, location, risk, reason, impact, recommendation, cleanable, source }
AnalysisResult { schema_version, file, status, findings, errors, summary }
```

Rules:
- No fake findings.
- Scanner errors are surfaced as `errors` and produce `partial` status when appropriate.
- The same finding should not be reported twice.

---

## 6. Security Controls

- Path validation (non-empty, absolute path).
- Symlinks rejected by default.
- Directories/non-regular files rejected.
- File contents are never executed.
- File size limit enforced before analysis.
- Scanner failures are isolated (best-effort per scanner).
- Future: archive extraction limits, parser size/time limits, path traversal protection, secure temp-file handling.

---

## 7. Roadmap

### Phase 1 — Foundation
- [x] Rust + Slint scaffold
- [x] Native file selection
- [x] File info command
- [x] Analysis result schema
- [x] Baseline error handling

### Phase 2 — Core Analysis Engine (in progress)
- [x] File type detection (magic bytes + extension)
- [x] ExifTool metadata adapter (JSON parsing)
- [x] Normalized findings + risk labels (initial rules)
- [x] Graceful fallback when ExifTool is missing
- [ ] Broader metadata field coverage and fixtures
- [ ] Compile/test verification in a full Rust+MSVC environment

### Phase 3 — Advanced Forensics
- Image / PDF / Office / Archive / Hidden Content scanners

### Phase 4 — Risk Engine
- Rule-based risk classification
- Dedup/merge and explanations

### Phase 5 — Cleaning Engine
- Copy-based cleaning
- Before/After + SHA-256
- Re-analysis verification

### Phase 6 — AI Integration
- Optional API key
- User-consented metadata summary only

### Phase 7 — Quality & Release
- Tests, performance, security review, packaging
