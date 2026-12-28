# Packaging (Windows)

Prerequisites:
- Rust toolchain (stable)
- Visual Studio Build Tools (MSVC)
- Slint build dependencies (handled by cargo)

Build release binary:

```powershell
cargo build --release
```

Output:
- `target/release/datashadow.exe`

Notes:
- ExifTool is optional but recommended for metadata extraction/cleaning.
- AI explainer is optional and disabled by default. Copy `docs/CONFIG.example.json` to `%APPDATA%/DataShadow/config.json` and set your own API key.
- This environment did not produce a verified release build due missing MSVC linker.
