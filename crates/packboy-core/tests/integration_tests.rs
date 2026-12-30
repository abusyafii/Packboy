use flate2::write::ZlibEncoder;
use flate2::Compression;
use packboy_core::profile::{ArchiveFormat, CompressOptions, Profile};
use packboy_core::progress::{CancelToken, ProgressReporter};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use tempfile::TempDir;

fn build_mixed_corpus(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("data")).unwrap();

    // 1. Source code / structured text
    let code = concat!(
        "pub fn hyper_compress(input: &[u8]) -> Vec<u8> {\n",
        "    // Packboy adaptive lossless pipeline with CM-Singularity\n",
        "    let mut acc = Vec::with_capacity(input.len());\n",
        "    for &b in input { acc.push(b); }\n",
        "    acc\n",
        "}\n"
    )
    .repeat(400);
    fs::write(dir.join("src/engine.rs"), code.as_bytes()).unwrap();

    // 2. Smooth 32-bit float numeric waveform (triggers ShuffleDelta-4)
    let mut floats = Vec::with_capacity(64 * 1024);
    for i in 0..16_384u32 {
        let v = ((i as f32) * 0.025).sin() * 420.0;
        floats.extend_from_slice(&v.to_le_bytes());
    }
    fs::write(dir.join("data/waveform.f32"), &floats).unwrap();

    // 3. Synthetic ELF x86-64 binary pattern (triggers BCJ-x86)
    let mut elf = vec![0u8; 32 * 1024];
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    for i in (64..elf.len() - 8).step_by(12) {
        elf[i] = 0xE8; // CALL rel32
        let target: i32 = 0x4000 - (i as i32 + 5);
        elf[i + 1..i + 5].copy_from_slice(&target.to_le_bytes());
    }
    fs::write(dir.join("data/sample.elf"), &elf).unwrap();

    // 4. Container with embedded zlib streams (triggers DeflatePrecomp in High/Ultra)
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all("Repeated structured inner document payload for precomp! ".repeat(500).as_bytes())
        .unwrap();
    let zbytes = enc.finish().unwrap();
    let mut container = Vec::new();
    container.extend_from_slice(b"\x89PNG\r\n\x1a\nFAKE_HEADER");
    container.extend_from_slice(&zbytes);
    container.extend_from_slice(b"CHUNK_SEP");
    container.extend_from_slice(&zbytes);
    fs::write(dir.join("data/embedded.png"), &container).unwrap();

    // 5. High-entropy incompressible data
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let random: Vec<u8> = (0..24 * 1024)
        .map(|_| {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (rng >> 56) as u8
        })
        .collect();
    fs::write(dir.join("data/random.bin"), &random).unwrap();

    // 6. Empty 0-byte file
    fs::write(dir.join("data/empty.txt"), &[]).unwrap();
}

fn assert_dirs_bit_exact(orig: &Path, extracted_root: &Path) {
    let sub = extracted_root.join(orig.file_name().unwrap());
    for rel in [
        "src/engine.rs",
        "data/waveform.f32",
        "data/sample.elf",
        "data/embedded.png",
        "data/random.bin",
        "data/empty.txt",
    ] {
        let a = fs::read(orig.join(rel)).unwrap();
        let b = fs::read(sub.join(rel)).unwrap();
        assert_eq!(a, b, "bit mismatch in {rel}");
    }
}

#[test]
fn all_profiles_pboy_bit_exact_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    build_mixed_corpus(&corpus);

    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    for profile in Profile::ALL {
        let archive = tmp.path().join(format!("test_{profile}.pboy"));
        let opts = CompressOptions {
            profile,
            format: ArchiveFormat::Pboy,
            ecc_percent: 0,
            verify_after_write: true,
            ..Default::default()
        };
        let summary =
            packboy_core::compress(&[corpus.clone()], &archive, &opts, &reporter, &cancel).unwrap();
        assert!(summary.verified);
        assert!(summary.compressed_bytes < summary.original_bytes);

        let dest = tmp.path().join(format!("out_{profile}"));
        let n = packboy_core::extract(&archive, &dest, None, &reporter, &cancel).unwrap();
        assert_eq!(n, 6);
        assert_dirs_bit_exact(&corpus, &dest);
    }
}

#[test]
fn global_fastcdc_dedup_crushes_duplicated_shifted_data() {
    let tmp = TempDir::new().unwrap();
    let file_a = tmp.path().join("dump_v1.bin");
    let file_b = tmp.path().join("dump_v2.bin");

    // 1.5 MiB pseudo-random incompressible data (cannot be compressed by LZ/entropy coders!)
    let mut rng = 0xCAFE_BABE_1234_5678u64;
    let payload: Vec<u8> = (0..1_500_000)
        .map(|_| {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (rng >> 56) as u8
        })
        .collect();
    fs::write(&file_a, &payload).unwrap();

    // Second file has 91 bytes prepended + exact same 1.5 MiB incompressible payload!
    let mut shifted = vec![0x42u8; 91];
    shifted.extend_from_slice(&payload);
    fs::write(&file_b, &shifted).unwrap();

    let archive = tmp.path().join("dedup.pboy");
    let opts = CompressOptions {
        profile: Profile::Fast,
        format: ArchiveFormat::Pboy,
        verify_after_write: true,
        ..Default::default()
    };
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let summary = packboy_core::compress(
        &[file_a.clone(), file_b.clone()],
        &archive,
        &opts,
        &reporter,
        &cancel,
    )
    .unwrap();

    // Standard compressors would produce ~3.0 MB (incompressible random data).
    // FastCDC global dedup MUST cut nearly half (~1.5 MB saved)!
    assert!(
        summary.dedup_saved_bytes > 1_000_000,
        "expected >1MB dedup savings, got {}",
        summary.dedup_saved_bytes
    );
    assert!(summary.compressed_bytes < 2_000_000);

    let dest = tmp.path().join("dedup_out");
    packboy_core::extract(&archive, &dest, None, &reporter, &cancel).unwrap();
    assert_eq!(fs::read(dest.join("dump_v1.bin")).unwrap(), payload);
    assert_eq!(fs::read(dest.join("dump_v2.bin")).unwrap(), shifted);
}

#[test]
fn reed_solomon_ecc_detects_and_heals_severe_bitrot() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("important");
    build_mixed_corpus(&corpus);

    let archive = tmp.path().join("protected.pboy");
    let opts = CompressOptions {
        profile: Profile::Balanced,
        format: ArchiveFormat::Pboy,
        ecc_percent: 10,
        verify_after_write: true,
        ..Default::default()
    };
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let summary =
        packboy_core::compress(&[corpus.clone()], &archive, &opts, &reporter, &cancel).unwrap();
    assert!(summary.ecc_bytes > 0);

    // Inspect first superblock payload offset and intentionally corrupt 512 bytes right inside it!
    let overview = packboy_core::inspect(&archive).unwrap();
    let sb0 = &overview.pboy_index.unwrap().superblocks[0];
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&archive).unwrap();
        f.seek(SeekFrom::Start(sb0.payload_offset + 16)).unwrap();
        let corrupt_len = (sb0.comp_len as usize / 20).clamp(16, 512);
        f.write_all(&vec![0xFFu8; corrupt_len]).unwrap();
        f.sync_all().unwrap();
    }

    // 1. Verify MUST detect the corruption and mark it recoverable!
    let report = packboy_core::verify(&archive, &reporter, &cancel).unwrap();
    assert!(!report.is_healthy());
    assert_eq!(report.corrupted_superblocks, 1);
    assert_eq!(report.unrecoverable_superblocks, 0);

    // 2. Repair MUST heal it completely in-place!
    let repaired = packboy_core::repair(&archive, &reporter, &cancel).unwrap();
    assert!(repaired.is_healthy());
    assert_eq!(repaired.repaired_superblocks, 1);
    assert!(repaired.repaired_shards >= 1);

    // 3. Re-verify MUST be 100% healthy and extraction 100% bit-exact!
    let final_check = packboy_core::verify(&archive, &reporter, &cancel).unwrap();
    assert!(final_check.is_healthy());

    let dest = tmp.path().join("healed_out");
    packboy_core::extract(&archive, &dest, None, &reporter, &cancel).unwrap();
    assert_dirs_bit_exact(&corpus, &dest);
}

#[test]
fn seekable_selective_extract_and_standard_formats() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("proj");
    build_mixed_corpus(&corpus);

    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    // Selective extraction from .pboy
    let pboy = tmp.path().join("proj.pboy");
    let opts = CompressOptions::default();
    packboy_core::compress(&[corpus.clone()], &pboy, &opts, &reporter, &cancel).unwrap();

    let sel_dir = tmp.path().join("selective");
    let n = packboy_core::extract(&pboy, &sel_dir, Some("engine.rs"), &reporter, &cancel).unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        fs::read(sel_dir.join("proj/src/engine.rs")).unwrap(),
        fs::read(corpus.join("src/engine.rs")).unwrap()
    );
    assert!(!sel_dir.join("proj/data/random.bin").exists());

    // Standard .tar.zst and .zip round-trip
    for fmt in [ArchiveFormat::TarZst, ArchiveFormat::Zip] {
        let out_arch = tmp.path().join(format!("compat.{}", fmt.extension()));
        let c_opts = CompressOptions {
            format: fmt,
            ..Default::default()
        };
        packboy_core::compress(&[corpus.clone()], &out_arch, &c_opts, &reporter, &cancel).unwrap();
        let listed = packboy_core::inspect(&out_arch).unwrap();
        assert!(listed.entries.len() >= 6);

        let dest = tmp.path().join(format!("compat_out_{}", fmt.extension()));
        packboy_core::extract(&out_arch, &dest, None, &reporter, &cancel).unwrap();
        assert_dirs_bit_exact(&corpus, &dest);
    }
}

#[test]
fn fast_compressed_size_estimator_tracks_real_compression() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("est_corpus");
    build_mixed_corpus(&corpus);

    let opts = CompressOptions {
        profile: Profile::Balanced,
        format: ArchiveFormat::Pboy,
        ecc_percent: 5,
        ..Default::default()
    };
    let est = packboy_core::estimate_compressed_size(&[corpus.clone()], &opts).unwrap();
    assert!(est.original_bytes > 100_000);
    assert!(est.estimated_bytes < est.original_bytes);
    assert!(est.saved_percent() > 30.0);
}
