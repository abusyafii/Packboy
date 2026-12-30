<p align="center">
  <img src="packaging/linux/packboy.svg" width="96" height="96" alt="Packboy Logo" />
</p>

<h1 align="center">Packboy</h1>

<p align="center">
  <strong>Shrink massive files to a fraction. Zero data lost.</strong>
</p>

<p align="center">
  A hyper-adaptive, 100% lossless file compressor for Linux (Native Desktop &amp; CLI) written in Rust.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.86%2B-orange?style=flat-square&logo=rust" alt="Rust 1.86+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20(Wayland%20%2F%20X11)-24292F?style=flat-square&logo=linux" alt="Linux" />
  <img src="https://img.shields.io/badge/Integrity-BLAKE3%20%2B%20Reed--Solomon-8F1D1D?style=flat-square" alt="BLAKE3 + Reed-Solomon ECC" />
  <img src="https://img.shields.io/badge/License-GPLv3-374151?style=flat-square" alt="GPLv3 License" />
</p>

---

## Why Packboy?

Standard archivers (`zip`, `gzip`, `zstd`, `7z`) compress files as a single undifferentiated stream using one static algorithm and a limited sliding window. On real-world multi-gigabyte workloads — backups, databases, source trees, logs, binaries, and mixed folders — they leave substantial compression ratio and safety on the table.

**Packboy** introduces the **Packboy Hyper-Adaptive Engine (PHAE)** inside its native `.pboy` format — while remaining fully compatible with standard `.tar.zst` and `.zip` archives:

- **Global Deduplication Across Multi-GB Files** — Streaming normalized **FastCDC** (Gear rolling hash) + **BLAKE3** chunking finds identical or shifted blocks anywhere across massive datasets, even gigabytes apart, while keeping RAM strictly bounded.
- **Reversible Semantic Pre-Conditioning** — Automatically analyzes each superblock and applies strictly bijective transforms before compression:
  - `ShuffleDelta` (`2/4/8`-byte transpose + delta) for numeric arrays, float tensors, raw media, and telemetry.
  - `BCJ-x86` branch target normalization for Linux ELF binaries and `.so` libraries.
  - `DeflatePrecomp` *(verified bit-exact)* to unpack embedded Zlib/DEFLATE streams inside PNG/ZIP/Office/JAR/PDF files for deeper solid compression.
- **Pure-Rust `CM-Singularity` Context-Mixing Engine** — A built-in bitwise logistic neural context mixer (Order 0–4, Sparse, Word-Hash, and Long-Range LZ Match models with SSE calibration and 32-bit carryless range coding). In **Ultra** mode, Packboy races `LZMA2`, `Brotli-11`, `Zstd-19`, and `CM-Singularity` per superblock and picks the smallest bit-exact output (or raw `Store` passthrough for already-encrypted/random data).
- **Zero-Corruption & Self-Healing Archives** — Every superblock and extracted file is verified with **BLAKE3** + archive-wide Merkle root, written atomically (`.part` → `fsync` → rename). Enable optional **Reed-Solomon ECC** (`5%–15%`) to **self-heal disk bit-rot in-place** with `packboy repair`.
- **Instant Seekable Access** — List contents or extract a single file from a huge `.pboy` archive without decompressing the entire archive.
- **Live Size & Time Estimator** — Predicts compressed size, space savings, and estimated duration in milliseconds before you even start compressing.
- **Matte Graphene Dark Desktop App** — Minimal, distraction-free native Linux GUI (`iced`) with Drag & Drop, single-row controls, live telemetry, and persistent settings.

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

> On datasets containing repeated or shifted multi-GB blocks (VM images, database backups, versioned folders), **FastCDC global deduplication** compounds these gains even further.

---

## Compression Profiles

| Profile | Strategy | Best For |
| :--- | :--- | :--- |
| **Fast** | Streaming `Zstd-3` (LDM) + FastCDC dedup + entropy bypass | Rapid multi-GB transfers & daily backups |
| **Balanced** | Adaptive `Zstd-15` / `Brotli-6` + BCJ & ShuffleDelta + dedup | Best everyday speed-to-ratio default |
| **High** | Solid `LZMA2` / `Brotli-11` + full pre-conditioning (incl. DeflatePrecomp) | Long-term storage & distribution |
| **Ultra** | Parallel multi-engine race (`LZMA2` vs `Brotli-11` vs `Zstd-19` vs **`CM-Singularity`**) | Maximum possible lossless density |

---

## Installation (Linux)

### Prerequisites
- Linux (Wayland or X11)
- Rust `1.86+` (`cargo` & `rustc`) and `gcc`

> No GTK or WebKit `-dev` system headers are required — the desktop app compiles cleanly in pure Rust with native `xdg-desktop-portal` file dialogs.

### Build & Install Locally

```bash
git clone git@github.com:abusyafii/Packboy.git
cd Packboy
cargo build --release --workspace
./packaging/linux/install.sh
```

This installs:
- **CLI**: `~/.local/bin/packboy`
- **Desktop App**: `~/.local/bin/packboy-gui`
- **Desktop Launcher & Icons**: `~/.local/share/applications/packboy.desktop` and `~/.local/share/icons/hicolor/`

---

## Usage

### Desktop App

Launch **Packboy** from your Linux application launcher, or run:

```bash
packboy-gui
```

- **Compress**: Drag & drop files or folders, preview live **Estimated Size & Time**, choose `Profile`, `Format`, `Integrity` (`ECC` / `BLAKE3`), and click **Compress**.
- **Extract**: Drop any `.pboy`, `.tar.zst`, or `.zip` archive to inspect its file tree instantly and extract everything or only filtered paths.
- **Verify**: Audit any `.pboy` archive's cryptographic BLAKE3 integrity or self-heal corrupted blocks using Reed-Solomon ECC.
- **Settings** *(gear icon, top-right)*: Configure worker threads, streaming memory cap (`256 MB` – `2 GB`), ECC parity (`5%` / `10%` / `15%`), FastCDC dedup, and defaults (`~/.config/packboy/settings.conf`).

### Command-Line Interface (`packboy`)

```bash
# Estimate compressed size & duration before compressing
packboy estimate ./large_dataset --profile balanced
packboy estimate ./large_dataset --profile ultra --ecc 5

# Compress with default Balanced profile
packboy compress ./my_project -o project.pboy

# Maximum lossless density + 5% Reed-Solomon self-healing ECC + 512 MB RAM cap
packboy compress ./database_backup -o backup.pboy --profile ultra --ecc 5 --max-mem-mb 512

# Standard universal formats
packboy compress ./my_project -o project.tar.zst
packboy compress ./my_project -o project.zip

# Instant seekable archive inspection (supports --json)
packboy list backup.pboy

# Full or selective single-file extraction (seekable on .pboy)
packboy extract backup.pboy -C ./restored
packboy extract backup.pboy -C ./restored --only "schema.sql"

# Cryptographic BLAKE3 audit & in-place Reed-Solomon self-healing
packboy verify backup.pboy
packboy repair backup.pboy

# Benchmark all Packboy profiles vs .tar.zst and .zip on your own files
packboy bench ./sample_folder
```

---

## Project Architecture

```text
Packboy/
├── crates/
│   ├── packboy-core/        # PHAE engine, FastCDC, Pre-Conditioners, CM-Singularity, .pboy format, ECC, zip/tar.zst
│   ├── packboy-cli/         # Command-line interface (`packboy`)
│   └── packboy-gui/         # Native Linux Graphene Dark desktop app (`packboy-gui`, iced)
├── packaging/linux/         # Freedesktop .desktop entry, icons (SVG/PNG), and install.sh
└── vendor/iced_winit/       # Local Wayland app_id boot-window patch (prevents GNOME dock ghost icons)
```

---

## Running Tests

```bash
cargo test --workspace
```

The test suite verifies:
- Bit-exact round-trips across all 4 profiles (`Fast`, `Balanced`, `High`, `Ultra`), pre-conditioners, and `CM-Singularity`.
- Shift-invariant FastCDC global deduplication on incompressible payloads.
- Intentional multi-hundred-byte archive corruption detection (`verify`) and full bit-exact Reed-Solomon in-place recovery (`repair`).
- Seekable single-file extraction, `.tar.zst` & `.zip` compatibility, and compressed size/time estimation.

---

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
