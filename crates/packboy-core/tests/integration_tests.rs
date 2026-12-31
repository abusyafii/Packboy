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

#[test]
fn encrypted_pboy_roundtrip_and_hidden_metadata() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("secret_project");
    build_mixed_corpus(&corpus);

    let archive = tmp.path().join("vault.pboy");
    let password = "correct-horse-battery-staple";
    let opts = CompressOptions {
        profile: Profile::Balanced,
        format: ArchiveFormat::Pboy,
        ecc_percent: 0,
        verify_after_write: true,
        password: Some(password.to_string()),
        ..Default::default()
    };
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let summary =
        packboy_core::compress(&[corpus.clone()], &archive, &opts, &reporter, &cancel).unwrap();
    assert!(summary.encrypted);
    assert!(summary.verified);

    // 1. Verify probe detects encryption without needing password.
    let probe = packboy_core::peek_archive(&archive).unwrap();
    assert!(probe.encrypted);
    assert_eq!(probe.version, 2);

    // 2. Verify filenames are NOT leaked in plaintext anywhere in the archive bytes!
    let raw_archive_bytes = fs::read(&archive).unwrap();
    assert!(
        !raw_archive_bytes
            .windows(b"engine.rs".len())
            .any(|w| w == b"engine.rs"),
        "encrypted archive leaked filename 'engine.rs' in plaintext!"
    );
    assert!(
        !raw_archive_bytes
            .windows(b"waveform.f32".len())
            .any(|w| w == b"waveform.f32"),
        "encrypted archive leaked filename 'waveform.f32' in plaintext!"
    );

    // 3. Opening without password MUST return PasswordRequired.
    assert!(matches!(
        packboy_core::inspect(&archive),
        Err(packboy_core::error::PackboyError::PasswordRequired)
    ));

    // 4. Opening with wrong password MUST return DecryptionFailed.
    assert!(matches!(
        packboy_core::inspect_with_password(&archive, Some("wrong-password")),
        Err(packboy_core::error::PackboyError::DecryptionFailed)
    ));

    // 5. Opening, verifying, and extracting with correct password succeeds bit-exactly!
    let overview = packboy_core::inspect_with_password(&archive, Some(password)).unwrap();
    assert!(overview.encrypted);
    assert!(overview.entries.len() >= 6);

    let report =
        packboy_core::verify_with_password(&archive, Some(password), &reporter, &cancel).unwrap();
    assert!(report.is_healthy());
    assert!(report.encrypted);

    // Selective extraction on encrypted archive
    let sel_dir = tmp.path().join("sel_out");
    let n_sel = packboy_core::extract_with_password(
        &archive,
        &sel_dir,
        Some("engine.rs"),
        Some(password),
        &reporter,
        &cancel,
    )
    .unwrap();
    assert_eq!(n_sel, 1);
    assert_eq!(
        fs::read(sel_dir.join("secret_project/src/engine.rs")).unwrap(),
        fs::read(corpus.join("src/engine.rs")).unwrap()
    );

    // Full extraction on encrypted archive
    let full_dir = tmp.path().join("full_out");
    let n_full = packboy_core::extract_with_password(
        &archive,
        &full_dir,
        None,
        Some(password),
        &reporter,
        &cancel,
    )
    .unwrap();
    assert_eq!(n_full, 6);
    assert_dirs_bit_exact(&corpus, &full_dir);
}

#[test]
fn encrypted_pboy_with_ecc_heals_corrupted_superblock() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("enc_ecc");
    build_mixed_corpus(&corpus);

    let archive = tmp.path().join("enc_ecc.pboy");
    let password = "ultra-safe-passphrase";
    let opts = CompressOptions {
        profile: Profile::Balanced,
        format: ArchiveFormat::Pboy,
        ecc_percent: 10,
        verify_after_write: true,
        password: Some(password.to_string()),
        ..Default::default()
    };
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let summary =
        packboy_core::compress(&[corpus.clone()], &archive, &opts, &reporter, &cancel).unwrap();
    assert!(summary.encrypted);
    assert!(summary.ecc_bytes > 0);

    // Corrupt ciphertext bytes inside superblock #0.
    let overview = packboy_core::inspect_with_password(&archive, Some(password)).unwrap();
    let sb0 = &overview.pboy_index.unwrap().superblocks[0];
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&archive).unwrap();
        f.seek(SeekFrom::Start(sb0.payload_offset + 8)).unwrap();
        let corrupt_len = (sb0.comp_len as usize / 20).clamp(16, 256);
        f.write_all(&vec![0xAAu8; corrupt_len]).unwrap();
        f.sync_all().unwrap();
    }

    let report =
        packboy_core::verify_with_password(&archive, Some(password), &reporter, &cancel).unwrap();
    assert!(!report.is_healthy());
    assert_eq!(report.corrupted_superblocks, 1);
    assert_eq!(report.unrecoverable_superblocks, 0);

    let repaired =
        packboy_core::repair_with_password(&archive, Some(password), &reporter, &cancel).unwrap();
    assert!(repaired.is_healthy());
    assert_eq!(repaired.repaired_superblocks, 1);

    let dest = tmp.path().join("healed_enc_out");
    packboy_core::extract_with_password(&archive, &dest, None, Some(password), &reporter, &cancel)
        .unwrap();
    assert_dirs_bit_exact(&corpus, &dest);
}

#[test]
fn footer_ecc_heals_corrupted_footer_payload() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("footer_test");
    build_mixed_corpus(&corpus);

    let archive = tmp.path().join("footer_ecc.pboy");
    let opts = CompressOptions {
        profile: Profile::Balanced,
        format: ArchiveFormat::Pboy,
        ecc_percent: 10,
        verify_after_write: true,
        ..Default::default()
    };
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    packboy_core::compress(&[corpus.clone()], &archive, &opts, &reporter, &cancel).unwrap();

    // Locate footer_offset from the primary PboyTrailerV2 at EOF-96 and corrupt bytes right inside footer!
    let file_len = fs::metadata(&archive).unwrap().len();
    let raw = fs::read(&archive).unwrap();
    let trl_slice: [u8; packboy_core::format::spec::TRAILER_V2_SIZE] =
        raw[file_len as usize - packboy_core::format::spec::TRAILER_V2_SIZE..]
            .try_into()
            .unwrap();
    let trailer = packboy_core::format::spec::PboyTrailerV2::from_bytes_verified(&trl_slice).unwrap();
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&archive).unwrap();
        f.seek(SeekFrom::Start(trailer.footer_offset + 8)).unwrap();
        let corrupt_len = (trailer.footer_len as usize / 20).clamp(16, 64);
        f.write_all(&vec![0x55u8; corrupt_len]).unwrap();
        f.sync_all().unwrap();
    }

    // 1. Verify MUST detect the corrupted footer and mark archive unhealthy (recoverable).
    let report = packboy_core::verify(&archive, &reporter, &cancel).unwrap();
    assert!(!report.is_healthy());
    assert!(!report.footer_valid);

    // 2. Transparent self-healing allows immediate extraction even before repair!
    let dest_before = tmp.path().join("extract_before_repair");
    packboy_core::extract(&archive, &dest_before, None, &reporter, &cancel).unwrap();
    assert_dirs_bit_exact(&corpus, &dest_before);

    // 3. Repair heals the footer permanently in-place!
    let healed = packboy_core::repair(&archive, &reporter, &cancel).unwrap();
    assert!(healed.is_healthy());
    assert!(healed.metadata_repaired >= 1);
    assert!(healed.repaired_shards >= 1);

    // 4. Subsequent verify is 100% healthy!
    let after = packboy_core::verify(&archive, &reporter, &cancel).unwrap();
    assert!(after.is_healthy());
    assert!(after.footer_valid);
}

#[test]
fn footer_ecc_heals_corrupted_eof_trailer_and_header() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("catastrophic_meta");
    build_mixed_corpus(&corpus);

    let archive = tmp.path().join("resilient_vault.pboy");
    let password = "resilient-password-42";
    let opts = CompressOptions {
        profile: Profile::Balanced,
        format: ArchiveFormat::Pboy,
        ecc_percent: 10,
        verify_after_write: true,
        password: Some(password.to_string()),
        ..Default::default()
    };
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    packboy_core::compress(&[corpus.clone()], &archive, &opts, &reporter, &cancel).unwrap();

    // SIMULTANEOUSLY obliterate:
    // (a) Offset 0..96 (entire PboyHeader + CryptoHeader, including magic, salt & nonce!)
    // (b) Last 96 bytes at EOF (entire primary PboyTrailerV2 including EOF magic!)
    let file_len = fs::metadata(&archive).unwrap().len();
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&archive).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&[0xDEu8; 96]).unwrap();
        f.seek(SeekFrom::Start(
            file_len - packboy_core::format::spec::TRAILER_V2_SIZE as u64,
        ))
        .unwrap();
        f.write_all(&[0xADu8; packboy_core::format::spec::TRAILER_V2_SIZE])
            .unwrap();
        f.sync_all().unwrap();
    }

    // 1. Even with destroyed offset-0 header AND destroyed EOF magic, peek_archive MUST recover via backup trailer!
    let probe = packboy_core::peek_archive(&archive).unwrap();
    assert!(probe.encrypted);
    assert!(probe.ecc_enabled);

    // 2. Verify MUST detect both header & trailer corruption.
    let report =
        packboy_core::verify_with_password(&archive, Some(password), &reporter, &cancel).unwrap();
    assert!(!report.is_healthy());
    assert!(!report.header_valid);
    assert!(!report.trailer_valid);

    // 3. Repair MUST heal PboyHeader, CryptoHeader, and EOF TrailerV2 in-place!
    let healed =
        packboy_core::repair_with_password(&archive, Some(password), &reporter, &cancel).unwrap();
    assert!(healed.is_healthy());
    assert!(healed.metadata_repaired >= 3);

    // 4. Subsequent verify is 100% healthy and extraction is 100% bit-exact!
    let final_check =
        packboy_core::verify_with_password(&archive, Some(password), &reporter, &cancel).unwrap();
    assert!(final_check.is_healthy());
    assert!(final_check.header_valid);
    assert!(final_check.footer_valid);
    assert!(final_check.trailer_valid);

    let dest = tmp.path().join("recovered_vault");
    packboy_core::extract_with_password(&archive, &dest, None, Some(password), &reporter, &cancel)
        .unwrap();
    assert_dirs_bit_exact(&corpus, &dest);
}

#[test]
fn exclude_globs_and_gitignore_filtering() {
    let tmp = TempDir::new().unwrap();
    let proj = tmp.path().join("repo");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::create_dir_all(proj.join("target/debug")).unwrap();
    fs::create_dir_all(proj.join("node_modules/pkg")).unwrap();

    fs::write(proj.join(".gitignore"), "target/\n*.log\n!keep.log\n").unwrap();
    fs::write(proj.join("src/main.rs"), b"fn main() {}\n").unwrap();
    fs::write(proj.join("target/debug/app.bin"), b"ignored build artifact").unwrap();
    fs::write(proj.join("node_modules/pkg/index.js"), b"excluded via cli glob").unwrap();
    fs::write(proj.join("debug.log"), b"ignored log").unwrap();
    fs::write(proj.join("keep.log"), b"negated log MUST be kept").unwrap();
    fs::write(proj.join("scratch.tmp"), b"excluded tmp file").unwrap();

    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    for fmt in [ArchiveFormat::Pboy, ArchiveFormat::TarZst, ArchiveFormat::Zip] {
        let archive = tmp.path().join(format!("filtered.{}", fmt.extension()));
        let opts = CompressOptions {
            profile: Profile::Fast,
            format: fmt,
            verify_after_write: true,
            exclude_patterns: vec!["node_modules/".into(), "*.tmp".into()],
            respect_gitignore: true,
            ..Default::default()
        };
        packboy_core::compress(&[proj.clone()], &archive, &opts, &reporter, &cancel).unwrap();

        let listed = packboy_core::inspect(&archive).unwrap();
        let paths: Vec<&str> = listed.entries.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.iter().any(|p| p.ends_with("src/main.rs")), "missing main.rs in {fmt}");
        assert!(paths.iter().any(|p| p.ends_with("keep.log")), "missing negated keep.log in {fmt}");
        assert!(!paths.iter().any(|p| p.contains("target")), "target/ leaked in {fmt}");
        assert!(!paths.iter().any(|p| p.contains("node_modules")), "node_modules/ leaked in {fmt}");
        assert!(!paths.iter().any(|p| p.ends_with("debug.log")), "debug.log leaked in {fmt}");
        assert!(!paths.iter().any(|p| p.ends_with("scratch.tmp")), "scratch.tmp leaked in {fmt}");
    }
}

#[test]
fn extraction_restores_mtime_and_enforces_overwrite_policies() {
    use packboy_core::profile::{ExtractOptions, OverwritePolicy};
    use std::time::{Duration, UNIX_EPOCH};

    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("docs");
    fs::create_dir_all(&src_dir).unwrap();
    let file_path = src_dir.join("notes.txt");
    {
        let mut f = fs::File::create(&file_path).unwrap();
        f.write_all(b"original archived content").unwrap();
        // Set a deterministic historical mtime: 2022-05-01 00:00:00 UTC (1651363200)
        f.set_modified(UNIX_EPOCH + Duration::from_secs(1_651_363_200))
            .unwrap();
    }

    let archive = tmp.path().join("docs.pboy");
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();
    packboy_core::compress(
        &[src_dir.clone()],
        &archive,
        &CompressOptions::default(),
        &reporter,
        &cancel,
    )
    .unwrap();

    // 1. Fresh extract MUST restore exact mtime.
    let dest = tmp.path().join("out");
    packboy_core::extract(&archive, &dest, None, &reporter, &cancel).unwrap();
    let extracted_file = dest.join("docs/notes.txt");
    let restored_mtime = fs::metadata(&extracted_file)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(restored_mtime, 1_651_363_200);

    // Modify destination file to test conflict policies.
    fs::write(&extracted_file, b"local user edits").unwrap();

    // 2. Skip policy MUST leave local user edits untouched.
    let skip_opts = ExtractOptions {
        overwrite: OverwritePolicy::Skip,
        ..Default::default()
    };
    let n_skip =
        packboy_core::extract_with_options(&archive, &dest, &skip_opts, &reporter, &cancel).unwrap();
    assert_eq!(n_skip, 0);
    assert_eq!(fs::read(&extracted_file).unwrap(), b"local user edits");

    // 3. Rename policy MUST keep local edits AND write `notes (1).txt`.
    let rename_opts = ExtractOptions {
        overwrite: OverwritePolicy::Rename,
        ..Default::default()
    };
    let n_rename =
        packboy_core::extract_with_options(&archive, &dest, &rename_opts, &reporter, &cancel)
            .unwrap();
    assert_eq!(n_rename, 1);
    assert_eq!(fs::read(&extracted_file).unwrap(), b"local user edits");
    assert_eq!(
        fs::read(dest.join("docs/notes (1).txt")).unwrap(),
        b"original archived content"
    );

    // 4. Overwrite policy MUST replace local edits with archived content.
    let overwrite_opts = ExtractOptions {
        overwrite: OverwritePolicy::Overwrite,
        ..Default::default()
    };
    let n_ow =
        packboy_core::extract_with_options(&archive, &dest, &overwrite_opts, &reporter, &cancel)
            .unwrap();
    assert_eq!(n_ow, 1);
    assert_eq!(
        fs::read(&extracted_file).unwrap(),
        b"original archived content"
    );
}

#[test]
fn symlink_escape_attack_rejected_on_extract() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    // 1. Safe relative symlink within archive succeeds.
    let safe_dir = tmp.path().join("safe_links");
    fs::create_dir_all(&safe_dir).unwrap();
    fs::write(safe_dir.join("real.txt"), b"hello").unwrap();
    symlink("real.txt", safe_dir.join("alias.txt")).unwrap();

    let safe_arch = tmp.path().join("safe.pboy");
    packboy_core::compress(
        &[safe_dir.clone()],
        &safe_arch,
        &CompressOptions::default(),
        &reporter,
        &cancel,
    )
    .unwrap();
    let safe_out = tmp.path().join("safe_out");
    packboy_core::extract(&safe_arch, &safe_out, None, &reporter, &cancel).unwrap();
    assert_eq!(
        fs::read_link(safe_out.join("safe_links/alias.txt")).unwrap(),
        Path::new("real.txt")
    );

    // 2. Malicious escaping relative symlink (`../../../etc/passwd`) MUST be rejected!
    let evil_dir = tmp.path().join("evil_rel");
    fs::create_dir_all(&evil_dir).unwrap();
    symlink("../../../etc/passwd", evil_dir.join("escape")).unwrap();

    let evil_arch = tmp.path().join("evil_rel.pboy");
    packboy_core::compress(
        &[evil_dir],
        &evil_arch,
        &CompressOptions::default(),
        &reporter,
        &cancel,
    )
    .unwrap();
    let evil_out = tmp.path().join("evil_out");
    let res = packboy_core::extract(&evil_arch, &evil_out, None, &reporter, &cancel);
    assert!(
        matches!(res, Err(packboy_core::error::PackboyError::InvalidPath(_))),
        "expected InvalidPath for escaping symlink, got {res:?}"
    );

    // 3. Absolute symlink (`/etc/passwd`) MUST also be rejected!
    let abs_dir = tmp.path().join("evil_abs");
    fs::create_dir_all(&abs_dir).unwrap();
    symlink("/etc/passwd", abs_dir.join("abs_link")).unwrap();

    let abs_arch = tmp.path().join("evil_abs.pboy");
    packboy_core::compress(
        &[abs_dir],
        &abs_arch,
        &CompressOptions::default(),
        &reporter,
        &cancel,
    )
    .unwrap();
    let abs_out = tmp.path().join("abs_out");
    let res2 = packboy_core::extract(&abs_arch, &abs_out, None, &reporter, &cancel);
    assert!(
        matches!(res2, Err(packboy_core::error::PackboyError::InvalidPath(_))),
        "expected InvalidPath for absolute symlink, got {res2:?}"
    );
}

#[test]
fn bcj_arm64_transform_applied_and_roundtrips_bit_exact() {
    let tmp = TempDir::new().unwrap();
    let bin_path = tmp.path().join("app_aarch64.elf");

    // Synthetic AArch64 ELF binary with hundreds of PC-relative BL calls to the same target.
    let mut elf = vec![0u8; 48 * 1024];
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    let target_word: i32 = 0x1200;
    for w in (32..(elf.len() / 4) - 4).step_by(3) {
        let rel = (target_word - w as i32) as u32 & 0x03FF_FFFF;
        let bl = 0x9400_0000u32 | rel;
        elf[w * 4..w * 4 + 4].copy_from_slice(&bl.to_le_bytes());
    }
    fs::write(&bin_path, &elf).unwrap();

    let archive = tmp.path().join("arm64.pboy");
    let opts = CompressOptions {
        profile: Profile::Balanced,
        format: ArchiveFormat::Pboy,
        verify_after_write: true,
        ..Default::default()
    };
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let summary =
        packboy_core::compress(&[bin_path.clone()], &archive, &opts, &reporter, &cancel).unwrap();
    assert!(
        summary.transform_usage.contains_key("BCJ-ARM64"),
        "expected BCJ-ARM64 transform to activate, got {:?}",
        summary.transform_usage
    );

    let dest = tmp.path().join("arm64_out");
    packboy_core::extract(&archive, &dest, None, &reporter, &cancel).unwrap();
    assert_eq!(fs::read(dest.join("app_aarch64.elf")).unwrap(), elf);
}

#[test]
fn parallel_multi_superblock_extraction_and_selected_paths() {
    use packboy_core::profile::ExtractOptions;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("multi_sb");
    fs::create_dir_all(root.join("alpha")).unwrap();
    fs::create_dir_all(root.join("beta")).unwrap();

    // Generate 4 distinct files (~5.5 MiB total) so Fast profile (2 MiB superblocks) spawns 3+ superblocks!
    for idx in 0..4u8 {
        let mut buf = Vec::with_capacity(1_400_000);
        let mut rng =
            0x1020_3040_5060_7080u64 ^ ((idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for chunk_i in 0..700 {
            let line = format!("file={idx} rec={chunk_i:05} payload=");
            buf.extend_from_slice(line.as_bytes());
            for _ in 0..1970 {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                buf.push(b'a' + ((rng >> 59) as u8 % 26));
            }
            buf.push(b'\n');
        }
        let target = if idx < 2 {
            root.join(format!("alpha/part_{idx}.txt"))
        } else {
            root.join(format!("beta/part_{idx}.txt"))
        };
        fs::write(target, &buf).unwrap();
    }

    let archive = tmp.path().join("multi.pboy");
    let opts = CompressOptions {
        profile: Profile::Fast,
        format: ArchiveFormat::Pboy,
        verify_after_write: true,
        ..Default::default()
    };
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let summary =
        packboy_core::compress(&[root.clone()], &archive, &opts, &reporter, &cancel).unwrap();
    assert!(
        summary.superblock_count >= 3,
        "expected >=3 superblocks for parallel extraction test, got {}",
        summary.superblock_count
    );

    // 1. Parallel full extraction with 4 threads.
    let full_out = tmp.path().join("full_par");
    let par_opts = ExtractOptions {
        threads: 4,
        ..Default::default()
    };
    let n =
        packboy_core::extract_with_options(&archive, &full_out, &par_opts, &reporter, &cancel)
            .unwrap();
    assert_eq!(n, 4);
    for rel in [
        "alpha/part_0.txt",
        "alpha/part_1.txt",
        "beta/part_2.txt",
        "beta/part_3.txt",
    ] {
        assert_eq!(
            fs::read(full_out.join("multi_sb").join(rel)).unwrap(),
            fs::read(root.join(rel)).unwrap()
        );
    }

    // 2. Checkbox multi-selection (`selected_paths`) extracting 1 folder + 1 individual file!
    let sel_out = tmp.path().join("sel_multi");
    let sel_opts = ExtractOptions {
        selected_paths: vec![
            "multi_sb/alpha".to_string(),
            "multi_sb/beta/part_3.txt".to_string(),
        ],
        threads: 4,
        ..Default::default()
    };
    let n_sel =
        packboy_core::extract_with_options(&archive, &sel_out, &sel_opts, &reporter, &cancel)
            .unwrap();
    assert_eq!(n_sel, 3);
    assert!(sel_out.join("multi_sb/alpha/part_0.txt").exists());
    assert!(sel_out.join("multi_sb/alpha/part_1.txt").exists());
    assert!(sel_out.join("multi_sb/beta/part_3.txt").exists());
    assert!(!sel_out.join("multi_sb/beta/part_2.txt").exists());
}

#[test]
fn tar_gz_and_tar_xz_roundtrip_with_filters_and_selected_paths() {
    use packboy_core::profile::ExtractOptions;

    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("pkg");
    build_mixed_corpus(&corpus);
    fs::write(corpus.join("skip_me.tmp"), b"should be excluded").unwrap();

    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    for fmt in [ArchiveFormat::TarGz, ArchiveFormat::TarXz] {
        let arch = tmp.path().join(format!("bundle.{}", fmt.extension()));
        let opts = CompressOptions {
            profile: Profile::Fast,
            format: fmt,
            exclude_patterns: vec!["*.tmp".into()],
            ..Default::default()
        };
        let summary =
            packboy_core::compress(&[corpus.clone()], &arch, &opts, &reporter, &cancel).unwrap();
        assert!(summary.compressed_bytes < summary.original_bytes);

        let listed = packboy_core::inspect(&arch).unwrap();
        assert!(!listed.entries.iter().any(|e| e.path.ends_with("skip_me.tmp")));

        // Full extraction bit-exact
        let dest = tmp.path().join(format!("out_{}", fmt.extension()));
        packboy_core::extract(&arch, &dest, None, &reporter, &cancel).unwrap();
        assert_dirs_bit_exact(&corpus, &dest);

        // Selective extraction via selected_paths
        let sel_dest = tmp.path().join(format!("sel_{}", fmt.extension()));
        let sel_opts = ExtractOptions {
            selected_paths: vec!["pkg/src/engine.rs".into()],
            ..Default::default()
        };
        let n = packboy_core::extract_with_options(&arch, &sel_dest, &sel_opts, &reporter, &cancel)
            .unwrap();
        assert_eq!(n, 1);
        assert!(sel_dest.join("pkg/src/engine.rs").exists());
        assert!(!sel_dest.join("pkg/data/random.bin").exists());
    }
}

#[test]
fn split_archive_transparent_inspect_verify_extract_and_join() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("split_src");
    build_mixed_corpus(&corpus);

    let base_out = tmp.path().join("chunked.pboy");
    let opts = CompressOptions {
        profile: Profile::Balanced,
        format: ArchiveFormat::Pboy,
        verify_after_write: true,
        split_volume_bytes: Some(12 * 1024), // 12 KiB per volume -> creates multiple .part001..N!
        ..Default::default()
    };
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let summary =
        packboy_core::compress(&[corpus.clone()], &base_out, &opts, &reporter, &cancel).unwrap();
    assert!(
        summary.volume_paths.len() >= 3,
        "expected >=3 split volumes, got {}",
        summary.volume_paths.len()
    );
    let first_part = &summary.volume_paths[0];
    assert!(first_part.to_string_lossy().ends_with(".part001"));

    // 1. Transparent inspect, verify, and extract directly on `.part001`!
    let listed = packboy_core::inspect(first_part).unwrap();
    assert!(listed.entries.len() >= 6);

    let report = packboy_core::verify(first_part, &reporter, &cancel).unwrap();
    assert!(report.is_healthy());

    let dest = tmp.path().join("split_extracted");
    packboy_core::extract(first_part, &dest, None, &reporter, &cancel).unwrap();
    assert_dirs_bit_exact(&corpus, &dest);

    // 2. Explicit `join_split_volumes` reconstructs single valid `.pboy`.
    let joined = tmp.path().join("rejoined.pboy");
    packboy_core::split::join_split_volumes(first_part, &joined).unwrap();
    let rep2 = packboy_core::verify(&joined, &reporter, &cancel).unwrap();
    assert!(rep2.is_healthy());
}

#[test]
fn archive_diff_against_folder_and_archive() {
    use packboy_core::diff::{diff_archive, DiffOptions};

    let tmp = TempDir::new().unwrap();
    let v1 = tmp.path().join("proj_v1");
    fs::create_dir_all(v1.join("src")).unwrap();
    fs::write(v1.join("src/a.rs"), b"fn a() { 1 }\n").unwrap();
    fs::write(v1.join("src/b.rs"), b"fn b() { 2 }\n").unwrap();
    fs::write(v1.join("src/removed.rs"), b"old file\n").unwrap();

    let arch_v1 = tmp.path().join("v1.pboy");
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();
    packboy_core::compress(
        &[v1.clone()],
        &arch_v1,
        &CompressOptions::default(),
        &reporter,
        &cancel,
    )
    .unwrap();

    // Build v2 folder with: a.rs unchanged, b.rs modified, removed.rs deleted, added.rs added.
    let v2 = tmp.path().join("proj_v2");
    fs::create_dir_all(v2.join("src")).unwrap();
    fs::write(v2.join("src/a.rs"), b"fn a() { 1 }\n").unwrap();
    fs::write(v2.join("src/b.rs"), b"fn b() { 22222 }\n").unwrap();
    fs::write(v2.join("src/added.rs"), b"brand new\n").unwrap();

    // 1. Archive vs Directory diff
    let d1 = diff_archive(&arch_v1, &v2, &DiffOptions::default()).unwrap();
    assert!(!d1.is_identical());
    assert_eq!(d1.unchanged_count, 1);
    assert_eq!(d1.added.len(), 1);
    assert!(d1.added[0].path.ends_with("src/added.rs"));
    assert_eq!(d1.modified.len(), 1);
    assert!(d1.modified[0].path.ends_with("src/b.rs"));
    assert_eq!(d1.removed.len(), 1);
    assert!(d1.removed[0].path.ends_with("src/removed.rs"));

    // 2. Archive vs Archive diff
    let arch_v2 = tmp.path().join("v2.pboy");
    packboy_core::compress(
        &[v2.clone()],
        &arch_v2,
        &CompressOptions::default(),
        &reporter,
        &cancel,
    )
    .unwrap();
    let d2 = diff_archive(&arch_v1, &arch_v2, &DiffOptions::default()).unwrap();
    assert_eq!(d2.unchanged_count, 1);
    assert_eq!(d2.added.len(), 1);
    assert_eq!(d2.modified.len(), 1);
    assert_eq!(d2.removed.len(), 1);
}

#[test]
fn incremental_delta_backup_reuses_files_and_subfile_chunks_with_merkle_check() {
    use packboy_core::profile::ExtractOptions;

    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("db_backup");
    fs::create_dir_all(&data_dir).unwrap();

    // 1. Unchanged 300 KB incompressible file (tests full-file BaseFile reuse).
    let mut rng = 0x55AA_1234_9876_FEDCu64;
    let unchanged: Vec<u8> = (0..300_000)
        .map(|_| {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            (rng >> 56) as u8
        })
        .collect();
    fs::write(data_dir.join("static_blob.bin"), &unchanged).unwrap();

    // 2. Large 400 KB incompressible DB file that will have 1 KB patched on Day 2 (tests sub-file FastCDC chunk reuse!).
    let mut db_blob: Vec<u8> = (0..400_000)
        .map(|_| {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            (rng >> 56) as u8
        })
        .collect();
    fs::write(data_dir.join("ledger.db"), &db_blob).unwrap();

    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    // Day 1 full backup (encrypted + ECC to verify full feature composition!).
    let day1 = tmp.path().join("day1.pboy");
    let pw = "backup-vault-pw";
    let d1_opts = CompressOptions {
        profile: Profile::Fast,
        format: ArchiveFormat::Pboy,
        ecc_percent: 5,
        verify_after_write: true,
        password: Some(pw.into()),
        ..Default::default()
    };
    let s1 = packboy_core::compress(&[data_dir.clone()], &day1, &d1_opts, &reporter, &cancel)
        .unwrap();

    // Day 2 modifications: patch 1 KB in middle of ledger.db + add tiny new file; static_blob.bin untouched!
    for b in &mut db_blob[200_000..201_024] {
        *b ^= 0xFF;
    }
    fs::write(data_dir.join("ledger.db"), &db_blob).unwrap();
    fs::write(data_dir.join("day2_note.txt"), b"incremental snapshot note").unwrap();

    // Day 2 incremental delta backup referencing day1.pboy!
    let day2 = tmp.path().join("day2.pboy");
    let d2_opts = CompressOptions {
        profile: Profile::Fast,
        format: ArchiveFormat::Pboy,
        ecc_percent: 5,
        verify_after_write: true,
        password: Some(pw.into()),
        base_archive: Some(day1.clone()),
        base_password: Some(pw.into()),
        ..Default::default()
    };
    let s2 = packboy_core::compress(&[data_dir.clone()], &day2, &d2_opts, &reporter, &cancel)
        .unwrap();

    // Delta backup MUST reuse >500 KB from Day 1 (300 KB unchanged file + >250 KB unchanged chunks of ledger.db)!
    assert!(
        s2.base_reused_bytes > 500_000,
        "expected >500KB base reuse, got {}",
        s2.base_reused_bytes
    );
    // And Day 2 archive size MUST be dramatically smaller than Day 1!
    assert!(
        s2.compressed_bytes < s1.compressed_bytes / 3,
        "expected delta {} to be < 1/3 of full {}",
        s2.compressed_bytes,
        s1.compressed_bytes
    );

    // Extracting Day 2 WITHOUT --base MUST fail with a clear error.
    let err_no_base = packboy_core::extract_with_password(
        &day2,
        &tmp.path().join("fail_no_base"),
        None,
        Some(pw),
        &reporter,
        &cancel,
    );
    assert!(err_no_base.is_err());

    // Extracting Day 2 with a WRONG base archive MUST fail Merkle root verification!
    let wrong_base = tmp.path().join("wrong_base.pboy");
    fs::write(tmp.path().join("other.txt"), b"unrelated").unwrap();
    packboy_core::compress(
        &[tmp.path().join("other.txt")],
        &wrong_base,
        &CompressOptions {
            password: Some(pw.into()),
            ..Default::default()
        },
        &reporter,
        &cancel,
    )
    .unwrap();
    let err_wrong_base = packboy_core::extract_with_options(
        &day2,
        &tmp.path().join("fail_wrong_base"),
        &ExtractOptions {
            password: Some(pw.into()),
            base_archive: Some(wrong_base),
            base_password: Some(pw.into()),
            ..Default::default()
        },
        &reporter,
        &cancel,
    );
    assert!(matches!(
        err_wrong_base,
        Err(packboy_core::error::PackboyError::ChecksumMismatch(_))
    ));

    // Extracting Day 2 with the exact matching Day 1 base MUST restore EVERY file 100% bit-exact!
    let restored = tmp.path().join("day2_restored");
    let n = packboy_core::extract_with_options(
        &day2,
        &restored,
        &ExtractOptions {
            password: Some(pw.into()),
            base_archive: Some(day1),
            base_password: Some(pw.into()),
            ..Default::default()
        },
        &reporter,
        &cancel,
    )
    .unwrap();
    assert_eq!(n, 3);
    assert_eq!(
        fs::read(restored.join("db_backup/static_blob.bin")).unwrap(),
        unchanged
    );
    assert_eq!(
        fs::read(restored.join("db_backup/ledger.db")).unwrap(),
        db_blob
    );
    assert_eq!(
        fs::read(restored.join("db_backup/day2_note.txt")).unwrap(),
        b"incremental snapshot note"
    );
}

#[test]
fn extreme_profile_beats_ultra_and_standard_formats_bit_exact() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("extreme_corpus");
    build_mixed_corpus(&corpus);

    // Add a realistic ~160 KiB structured CSV table where ColumnarCsv + Extreme codecs excel.
    let mut csv = String::from("timestamp,node_id,region,status,latency_ms,payload_bytes,service\n");
    let regions = ["ap-southeast-1", "us-east-1", "eu-central-1", "ap-northeast-1"];
    let statuses = ["200", "200", "200", "201", "204", "304", "502"];
    let services = ["gateway-edge", "auth-verifier", "billing-worker", "search-index"];
    for i in 0..2_600usize {
        csv.push_str(&format!(
            "2026-12-31T08:{:02}:{:02}Z,node-{:04},{},{},{},{},{}\n",
            (i / 60) % 60,
            i % 60,
            i % 64,
            regions[i % regions.len()],
            statuses[i % statuses.len()],
            10 + (i * 7) % 180,
            512 + (i * 13) % 8192,
            services[i % services.len()],
        ));
    }
    fs::write(corpus.join("data/telemetry.csv"), csv.as_bytes()).unwrap();

    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let pboy_extreme = tmp.path().join("out_extreme.pboy");
    let s_extreme = packboy_core::compress(
        &[corpus.clone()],
        &pboy_extreme,
        &CompressOptions {
            profile: Profile::Extreme,
            format: ArchiveFormat::Pboy,
            verify_after_write: true, // automatically invokes deep decode + raw_blake3 verification!
            ..Default::default()
        },
        &reporter,
        &cancel,
    )
    .unwrap();
    assert!(s_extreme.verified);

    let pboy_ultra = tmp.path().join("out_ultra.pboy");
    let s_ultra = packboy_core::compress(
        &[corpus.clone()],
        &pboy_ultra,
        &CompressOptions {
            profile: Profile::Ultra,
            format: ArchiveFormat::Pboy,
            verify_after_write: true,
            ..Default::default()
        },
        &reporter,
        &cancel,
    )
    .unwrap();

    let tar_zst = tmp.path().join("out.tar.zst");
    let s_tarzst = packboy_core::compress(
        &[corpus.clone()],
        &tar_zst,
        &CompressOptions {
            profile: Profile::Balanced,
            format: ArchiveFormat::TarZst,
            ..Default::default()
        },
        &reporter,
        &cancel,
    )
    .unwrap();

    let zip_out = tmp.path().join("out.zip");
    let s_zip = packboy_core::compress(
        &[corpus.clone()],
        &zip_out,
        &CompressOptions {
            profile: Profile::Balanced,
            format: ArchiveFormat::Zip,
            ..Default::default()
        },
        &reporter,
        &cancel,
    )
    .unwrap();

    assert!(
        s_extreme.compressed_bytes <= s_ultra.compressed_bytes,
        "Extreme ({} B) should be <= Ultra ({} B)",
        s_extreme.compressed_bytes,
        s_ultra.compressed_bytes
    );
    assert!(
        s_extreme.compressed_bytes < s_tarzst.compressed_bytes,
        "Extreme ({} B) should beat .tar.zst ({} B)",
        s_extreme.compressed_bytes,
        s_tarzst.compressed_bytes
    );
    assert!(
        s_extreme.compressed_bytes < s_zip.compressed_bytes,
        "Extreme ({} B) should beat .zip ({} B)",
        s_extreme.compressed_bytes,
        s_zip.compressed_bytes
    );

    // Explicit deep verification must pass 100%.
    let deep_report = packboy_core::verify_deep(&pboy_extreme, None, &reporter, &cancel).unwrap();
    assert!(deep_report.is_healthy());
    assert_eq!(
        deep_report.healthy_superblocks,
        deep_report.total_superblocks
    );

    // Extract and assert every file (including telemetry.csv) is 100% bit-exact.
    let extracted = tmp.path().join("extracted_extreme");
    packboy_core::extract(&pboy_extreme, &extracted, None, &reporter, &cancel).unwrap();
    assert_dirs_bit_exact(&corpus, &extracted);
    assert_eq!(
        fs::read(corpus.join("data/telemetry.csv")).unwrap(),
        fs::read(extracted.join("extreme_corpus/data/telemetry.csv")).unwrap()
    );
}

#[test]
fn extreme_profile_with_encryption_and_ecc_self_healing() {
    use std::io::{Seek, SeekFrom, Write};

    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("vault_src");
    fs::create_dir_all(&corpus).unwrap();

    let mut csv = String::from("id,email,plan,balance,country\n");
    for i in 0..1_200usize {
        csv.push_str(&format!(
            "{i},user{i}@example.org,{},{},{}\n",
            if i % 3 == 0 { "pro" } else { "free" },
            (i * 19) % 5000,
            ["ID", "SG", "JP", "DE"][i % 4]
        ));
    }
    fs::write(corpus.join("customers.csv"), csv.as_bytes()).unwrap();
    fs::write(
        corpus.join("app.rs"),
        "fn main() { println!(\"packboy extreme vault\"); }\n".repeat(400),
    )
    .unwrap();

    let archive = tmp.path().join("extreme_vault.pboy");
    let pw = "extreme-vault-2026!";
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let summary = packboy_core::compress(
        &[corpus.clone()],
        &archive,
        &CompressOptions {
            profile: Profile::Extreme,
            format: ArchiveFormat::Pboy,
            ecc_percent: 10,
            verify_after_write: true,
            password: Some(pw.into()),
            ..Default::default()
        },
        &reporter,
        &cancel,
    )
    .unwrap();
    assert!(summary.verified);
    assert!(summary.encrypted);

    // Inject bit-rot corruption into the first superblock payload!
    let (_hdr, idx) =
        packboy_core::format::reader::read_index_with_password(&archive, Some(pw)).unwrap();
    assert!(!idx.superblocks.is_empty());
    let sb0 = &idx.superblocks[0];
    {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&archive)
            .unwrap();
        let corrupt_len = (sb0.comp_len as usize).min(32);
        f.seek(SeekFrom::Start(sb0.payload_offset)).unwrap();
        f.write_all(&vec![0xA5u8; corrupt_len]).unwrap();
        f.sync_all().unwrap();
    }

    // Deep verify detects corruption AND confirms it is ECC-recoverable with valid deep decode!
    let damaged =
        packboy_core::verify_deep(&archive, Some(pw), &reporter, &cancel).unwrap();
    assert!(!damaged.is_healthy());
    assert_eq!(damaged.corrupted_superblocks, 1);
    assert_eq!(damaged.unrecoverable_superblocks, 0);

    // Repair in-place and re-run deep verification!
    let repaired =
        packboy_core::repair_with_password(&archive, Some(pw), &reporter, &cancel).unwrap();
    assert_eq!(repaired.repaired_superblocks, 1);
    assert!(repaired.is_healthy());

    let after_deep =
        packboy_core::verify_deep(&archive, Some(pw), &reporter, &cancel).unwrap();
    assert!(after_deep.is_healthy());

    // Extract with password and confirm 100% bit-exact restoration.
    let out_dir = tmp.path().join("vault_restored");
    packboy_core::extract_with_password(&archive, &out_dir, None, Some(pw), &reporter, &cancel)
        .unwrap();
    assert_eq!(
        fs::read(corpus.join("customers.csv")).unwrap(),
        fs::read(out_dir.join("vault_src/customers.csv")).unwrap()
    );
    assert_eq!(
        fs::read(corpus.join("app.rs")).unwrap(),
        fs::read(out_dir.join("vault_src/app.rs")).unwrap()
    );
}

#[test]
fn extreme_profile_bounded_memory_large_multi_superblock() {
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("big_extreme");
    fs::create_dir_all(&src_dir).unwrap();

    // 1. 17.5 MiB high-entropy stream forces >16 MiB superblock boundary split (2+ superblocks)
    //    while staying fast in debug tests via instant entropy bypass.
    let mut rng = 0xCAFE_BABE_1234_5678u64;
    let big_bin: Vec<u8> = (0..(17 * 1024 * 1024 + 512 * 1024))
        .map(|_| {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (rng >> 56) as u8
        })
        .collect();
    fs::write(src_dir.join("media_stream.bin"), &big_bin).unwrap();

    // 2. Structured CSV file in a separate content-class superblock exercises Extreme engines.
    let mut csv = String::from("ts,sensor,temp_c,humidity,zone\n");
    for i in 0..1_500usize {
        csv.push_str(&format!(
            "173560{:04},S-{:03},{:.1},{:.1},Z{}\n",
            i,
            i % 32,
            20.0 + (i % 15) as f32 * 0.5,
            45.0 + (i % 20) as f32 * 0.5,
            i % 5
        ));
    }
    fs::write(src_dir.join("sensors.csv"), csv.as_bytes()).unwrap();

    let archive = tmp.path().join("big_extreme.pboy");
    let reporter = ProgressReporter::noop();
    let cancel = CancelToken::new();

    let summary = packboy_core::compress(
        &[src_dir.clone()],
        &archive,
        &CompressOptions {
            profile: Profile::Extreme,
            format: ArchiveFormat::Pboy,
            max_memory_bytes: 256 * 1024 * 1024, // strictly bounds workers to 1 (256 / 192 = 1)
            verify_after_write: true,
            ..Default::default()
        },
        &reporter,
        &cancel,
    )
    .unwrap();

    assert!(summary.verified);
    assert!(
        summary.superblock_count >= 3,
        "expected >=3 superblocks for 17.5 MiB + CSV at 16 MiB target, got {}",
        summary.superblock_count
    );

    let extracted = tmp.path().join("big_extreme_out");
    packboy_core::extract(&archive, &extracted, None, &reporter, &cancel).unwrap();
    assert_eq!(
        fs::read(src_dir.join("media_stream.bin")).unwrap(),
        fs::read(extracted.join("big_extreme/media_stream.bin")).unwrap()
    );
    assert_eq!(
        fs::read(src_dir.join("sensors.csv")).unwrap(),
        fs::read(extracted.join("big_extreme/sensors.csv")).unwrap()
    );
}
