<p align="center">
  <img src="packaging/linux/packboy.svg" width="96" height="96" alt="Packboy Logo" />
</p>

<h1 align="center">Packboy</h1>

<p align="center">
  <strong>Shrink massive files to a fraction. Zero data lost.</strong>
</p>

<p align="center">
  A hyper-adaptive, 100% lossless, encrypted &amp; self-healing file archiver for Linux (Native Desktop &amp; CLI) written in Rust.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.86%2B-orange?style=flat-square&logo=rust" alt="Rust 1.86+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20(Wayland%20%2F%20X11)-24292F?style=flat-square&logo=linux" alt="Linux" />
  <img src="https://img.shields.io/badge/Security-Argon2id%20%2B%20XChaCha20--Poly1305-2B4C7E?style=flat-square" alt="Argon2id + XChaCha20-Poly1305" />
  <img src="https://img.shields.io/badge/Integrity-BLAKE3%20%2B%20Reed--Solomon-8F1D1D?style=flat-square" alt="BLAKE3 + Reed-Solomon ECC" />
  <img src="https://img.shields.io/badge/License-GPLv3-374151?style=flat-square" alt="GPLv3 License" />
</p>

---

## Why Packboy?

Standard archivers (`zip`, `gzip`, `zstd`, `7z`) compress files as a single undifferentiated stream using one static algorithm and a limited sliding window. On real-world multi-gigabyte workloads — backups, databases, source trees, logs, binaries, and mixed folders — they leave substantial compression ratio, speed, and data safety on the table.

**Packboy** introduces the **Packboy Hyper-Adaptive Engine (PHAE v2)** inside its native `.pboy` format — while remaining fully compatible with `.tar.zst`, `.tar.gz`, `.tar.xz`, `.zip`, and multi-volume `.part001` split archives:

- **Global Deduplication with Bounded RAM** — Streaming normalized **FastCDC** (Gear rolling hash) + **BLAKE3** chunking finds identical or shifted blocks anywhere across massive datasets, even gigabytes apart, while keeping both buffers and the dedup table strictly capped inside your memory budget.
- **Reversible Semantic Pre-Conditioning** — Automatically analyzes each superblock and applies strictly bijective transforms before compression:
  - `ShuffleDelta` (`2/4/8`-byte transpose + delta) for numeric arrays, float tensors, raw media, and telemetry.
  - `BCJ-x86` &amp; `BCJ-ARM64` branch target normalization for x86/x86-64 and AArch64 ELF/PE/Mach-O binaries and `.so` libraries.
  - `DeflatePrecomp` *(verified bit-exact)* to unpack embedded Zlib/DEFLATE streams inside PNG/ZIP/Office/JAR/PDF files for deeper solid compression.
- **Pure-Rust `CM-Singularity` Context-Mixing Engine** — A built-in bitwise logistic neural context mixer (Order 0–4, Sparse, Word-Hash, and Long-Range LZ Match models with SSE calibration and 32-bit carryless range coding). In **Ultra** mode, Packboy races `LZMA2`, `Brotli-11`, `Zstd-19`, and `CM-Singularity` per superblock and picks the smallest bit-exact output (or raw `Store` passthrough for already-encrypted/random data).
- **Authenticated Encryption (`Argon2id` + `XChaCha20-Poly1305`)** — Protect `.pboy` archives with password-derived 256-bit keys (`Argon2id`, 64 MiB) and domain-separated AEAD encryption across **both** superblock payloads and the seekable `ArchiveIndex` footer — hiding filenames, folder trees, sizes, and hashes completely while binding headers as AAD.
- **True Self-Healing Archives (Blocks + Header + Footer + Trailer)** — Every superblock and extracted file is verified with **BLAKE3** + archive-wide Merkle root, written atomically (`.part` → `fsync` → rename). Enable **Reed-Solomon ECC** (`5%–25%`) to self-heal disk bit-rot in-place with `packboy repair` — including redundant backups for **offset-0 headers, `CryptoHeader`, index footer ECC parity, and 3× TMR EOF trailers**.
- **Parallel Seekable Extraction &amp; Hardening** — List contents instantly or extract selected files/folders from huge `.pboy` archives using multi-threaded lookahead superblock decoding, restoring exact Unix permissions &amp; `mtime`, configurable conflict policies (`overwrite`, `skip`, `rename`), and strict Zip-Slip &amp; symlink-escape protection.
- **Incremental Delta Backups &amp; Archive Diff** — Compare archives against live folders or other archives (`packboy diff`) and create tiny incremental `.pboy` snapshots (`--base`) that reuse unchanged files and unchanged sub-file FastCDC chunks from a Merkle-verified base archive.
- **Multi-Volume Splitting &amp; Universal Formats** — Split any archive with `--split` (e.g. `500M`, `2G`), inspect/extract `.part001` series transparently without manual joining, or reassemble with `packboy join`. Full support for `.pboy`, `.tar.zst`, `.tar.gz`, `.tar.xz`, and `.zip`, plus `--exclude` globs and `--gitignore`.
- **Matte Graphene Dark Desktop App** — Minimal, distraction-free native Linux GUI (`iced`) with OS **Open With Packboy** (`%F`) &amp; `*.pboy` MIME registration, Smart Drop, interactive **Archive Explorer Tree** with tri-state checkboxes, password unlock screen, live size/time estimator, and persistent settings.

---

## Real-World Benchmark

Measured with `packboy bench ./crates` on Packboy's own Rust source tree (`251 KB`, 41 files):

| Mode | Output Size | Saved | Ratio | Winning Engine |
| :--- | :---: | :---: | :---: | :--- |
| **Packboy `.pboy` (Ultra)** | **45.37 KB** | **81.9%** | **5.53×** | **`CM-Singularity`** |
| Packboy `.pboy` (High) | 46.82 KB | 81.3% | 5.36× | `Brotli-11` |
| Packboy `.pboy` (Balanced) | 51.95 KB | 79.3% | 4.83× | `Brotli-6` |
| Standard `.tar.zst` (Balanced) | 52.23 KB | 79.2% | 4.81× | `Zstd-12` |
| Packboy `.pboy` (Fast) | 59.55 KB | 76.3% | 4.21× | `Zstd-3` |
| Standard `.zip` (Deflate) | 75.95 KB | 69.7% | 3.30× | `ZIP-Deflated` |

> On datasets containing repeated or shifted multi-GB blocks (VM images, database backups, versioned folders), **FastCDC global deduplication** and **`--base` incremental delta snapshots** compound these gains even further.

---

## Compression Profiles

| Profile | Strategy | Best For |
| :--- | :--- | :--- |
| **Fast** | Streaming `Zstd-3` (LDM) + FastCDC dedup + entropy bypass | Rapid multi-GB transfers &amp; daily backups |
| **Balanced** | Adaptive `Zstd-15` / `Brotli-6` + `BCJ-x86`/`BCJ-ARM64` &amp; `ShuffleDelta` + dedup | Best everyday speed-to-ratio default |
| **High** | Solid `LZMA2` / `Brotli-11` + full pre-conditioning (incl. `DeflatePrecomp`) | Long-term storage &amp; distribution |
| **Ultra** | Parallel multi-engine race (`LZMA2` vs `Brotli-11` vs `Zstd-19` vs **`CM-Singularity`**) | Maximum possible lossless density |

---

## Installation (Linux)

### Prerequisites
- Linux (Wayland or X11)
- Rust `1.86+` (`cargo` &amp; `rustc`) and `gcc`

> No GTK or WebKit `-dev` system headers are required — the desktop app compiles cleanly in pure Rust with native `xdg-desktop-portal` file dialogs.

### Build &amp; Install Locally

```bash
git clone git@github.com:abusyafii/Packboy.git
cd Packboy
cargo build --release --workspace
./packaging/linux/install.sh
```

This installs:
- **CLI**: `~/.local/bin/packboy`
- **Desktop App**: `~/.local/bin/packboy-gui`
- **MIME Type &amp; File Icons**: `~/.local/share/mime/packages/packboy.xml` (`application/x-packboy` → `*.pboy`) and `~/.local/share/icons/hicolor/{32..256,scalable}/{apps,mimetypes}/`
- **Desktop Launcher**: `~/.local/share/applications/packboy.desktop` (with `Open With Packboy` `%F` support)

---

## Usage

### Desktop App

Launch **Packboy** from your Linux application launcher, double-click any `.pboy` archive, or run:

```bash
packboy-gui [files-or-archive...]
```

- **Compress**: Drag &amp; drop files or folders, preview live **Estimated Size &amp; Time**, choose `Profile`, `Format` (`.pboy`, `.tar.zst`, `.tar.gz`, `.tar.xz`, `.zip`), `Security &amp; Integrity` (`Encrypt`, `ECC`, `BLAKE3`), click **Compress**, and jump straight to **Open Folder** or **Inspect Archive**.
- **Extract**: Drop any `.pboy`, `.tar.zst`, `.tar.gz`, `.tar.xz`, `.zip`, or `.part001` archive (auto-routed via Smart Drop), unlock encrypted vaults, browse with the interactive **Archive Explorer Tree** + tri-state checkboxes, select **On Conflict** (`Overwrite` / `Skip` / `Rename`), and extract all or selected files.
- **Verify**: Audit any `.pboy` archive's cryptographic BLAKE3 integrity (including encrypted archives and header/footer/trailer health) or self-heal damaged archives in-place using Reed-Solomon ECC.
- **Settings** *(gear icon, top-right)*: Configure worker threads, streaming memory cap (`256 MB` – `2 GB`), ECC parity (`5%` / `10%` / `15%`), FastCDC dedup, `.gitignore` filtering, comma-separated exclude globs, and defaults (`~/.config/packboy/settings.conf`).

### Command-Line Interface (`packboy`)

```bash
# Estimate compressed size & duration (supports --exclude and --gitignore)
packboy estimate ./my_project --profile balanced --gitignore -x 'node_modules/'

# Compress with Balanced profile, respecting .gitignore and excluding temp files
packboy compress ./my_project -o project.pboy --gitignore -x '*.tmp' -x 'dist/'

# Encrypted + 10% Reed-Solomon self-healing archive (prompts interactively for password)
packboy compress ./database_backup -o vault.pboy --profile ultra --encrypt --ecc 10 --max-mem-mb 512

# Standard universal formats (.tar.zst, .tar.gz, .tar.xz, .zip)
packboy compress ./my_project -o project.tar.zst
packboy compress ./my_project -o project.tar.gz
packboy compress ./my_project -o project.tar.xz
packboy compress ./my_project -o project.zip

# Split huge archives into multi-volume parts and extract transparently (or join)
packboy compress ./dataset -o dataset.pboy --split 2G
packboy extract dataset.pboy.part001 -C ./restored
packboy join dataset.pboy.part001 -o dataset.pboy

# Instant seekable archive inspection (supports --json & encrypted prompt / PACKBOY_PASSWORD)
packboy list vault.pboy

# Full or selective extraction with conflict policy (overwrite | skip | rename)
packboy extract vault.pboy -C ./restored --on-conflict skip
packboy extract vault.pboy -C ./restored --only "schema.sql"

# Compare an archive against a folder on disk or another archive
packboy diff day1.pboy ./database_backup --gitignore
packboy diff day1.pboy day2.pboy --json

# Incremental delta backup referencing a full base archive (reuses unchanged files & chunks)
packboy compress ./database_backup -o day2.pboy --base day1.pboy
packboy extract day2.pboy --base day1.pboy -C ./restored_day2

# Cryptographic BLAKE3 audit & in-place Reed-Solomon self-healing (blocks + header/footer/trailer)
packboy verify vault.pboy
packboy repair vault.pboy

# Benchmark all Packboy profiles vs .tar.zst and .zip on your own files
packboy bench ./sample_folder
```

---

## Project Architecture

```text
Packboy/
├── crates/
│   ├── packboy-core/        # PHAE v2 engine, FastCDC, BCJ-x86/ARM64, ShuffleDelta, DeflatePrecomp,
│   │                        # CM-Singularity, Argon2id/XChaCha20-Poly1305, .pboy v2 + delta + ECC,
│   │                        # glob/.gitignore filter, split/join, diff, tar.zst/tar.gz/tar.xz/zip
│   ├── packboy-cli/         # Command-line interface (`packboy`) with SIGINT graceful cleanup
│   └── packboy-gui/         # Native Linux Graphene Dark desktop app (`packboy-gui`, iced)
├── packaging/linux/         # Freedesktop .desktop entry, MIME XML, icons (SVG/PNG), and install.sh
└── vendor/iced_winit/       # Local Wayland app_id boot-window patch (prevents GNOME dock ghost icons)
```

---

## Running Tests

```bash
cargo test --workspace
```

The test suite (**36 unit &amp; integration tests**) verifies:
- Bit-exact round-trips across all 4 profiles (`Fast`, `Balanced`, `High`, `Ultra`), `BCJ-x86`, `BCJ-ARM64`, `ShuffleDelta`, `DeflatePrecomp`, and `CM-Singularity`.
- Authenticated encryption (`Argon2id` + `XChaCha20-Poly1305`): zero plaintext filename leakage, `PasswordRequired` / `DecryptionFailed`, AAD header tamper detection, and superblock ID swap rejection.
- Full self-healing Reed-Solomon ECC: superblock ciphertext recovery, `footer_payload` recovery, and simultaneous catastrophic destruction of offset-0 `PboyHeader`+`CryptoHeader` and EOF trailer.
- Shift-invariant FastCDC deduplication, `BoundedDedupMap` memory eviction cap, parallel multi-superblock extraction, and `selected_paths` multi-selection.
- Glob `--exclude` &amp; `.gitignore` (with `!negation`), `mtime` restoration, `Overwrite` / `Skip` / `Rename` conflict policies, and symlink-escape rejection.
- `.tar.zst`, `.tar.gz`, `.tar.xz`, `.zip` compatibility, multi-volume `--split` / `join` / transparent `.part001`, `diff`, and Merkle-verified `--base` incremental delta backups.

---

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
