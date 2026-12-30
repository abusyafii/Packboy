use crate::error::{PackboyError, Result};
use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};

/// Number of data shards per protected superblock payload.
pub const ECC_DATA_SHARDS: usize = 16;

/// Metadata stored per superblock to enable localized corruption detection & Reed-Solomon self-healing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EccRecord {
    pub data_shards: u8,
    pub parity_shards: u8,
    pub shard_len: u32,
    /// File offset where concatenated parity shards are stored.
    pub parity_offset: u64,
    /// Total length of parity bytes (`parity_shards * shard_len`).
    pub parity_len: u64,
    /// BLAKE3 hash of every shard (`data_shards + parity_shards` entries).
    pub shard_hashes: Vec<[u8; 32]>,
}

/// Encodes Reed-Solomon parity shards for a compressed superblock payload.
///
/// Returns `(parity_bytes, EccRecord_with_zero_offset)`. Caller fills `parity_offset` when writing.
pub fn encode_ecc(payload: &[u8], ecc_percent: u8) -> Result<(Vec<u8>, EccRecord)> {
    let data_shards = ECC_DATA_SHARDS;
    let parity_shards = ((data_shards * ecc_percent as usize).div_ceil(100)).clamp(1, 8);
    let shard_len = payload.len().div_ceil(data_shards).max(16);

    let rs = ReedSolomon::new(data_shards, parity_shards).map_err(|e| {
        PackboyError::EccRecoveryFailed(format!("failed to initialize Reed-Solomon codec: {e}"))
    })?;

    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(data_shards + parity_shards);
    for i in 0..data_shards {
        let mut shard = vec![0u8; shard_len];
        let start = i * shard_len;
        if start < payload.len() {
            let end = (start + shard_len).min(payload.len());
            shard[..end - start].copy_from_slice(&payload[start..end]);
        }
        shards.push(shard);
    }
    for _ in 0..parity_shards {
        shards.push(vec![0u8; shard_len]);
    }

    rs.encode(&mut shards)
        .map_err(|e| PackboyError::EccRecoveryFailed(format!("ECC encode failed: {e}")))?;

    let shard_hashes: Vec<[u8; 32]> = shards
        .iter()
        .map(|s| *blake3::hash(s).as_bytes())
        .collect();

    let mut parity_bytes = Vec::with_capacity(parity_shards * shard_len);
    for shard in &shards[data_shards..] {
        parity_bytes.extend_from_slice(shard);
    }

    let record = EccRecord {
        data_shards: data_shards as u8,
        parity_shards: parity_shards as u8,
        shard_len: shard_len as u32,
        parity_offset: 0,
        parity_len: parity_bytes.len() as u64,
        shard_hashes,
    };

    Ok((parity_bytes, record))
}

/// Attempts to heal a corrupted superblock payload using its Reed-Solomon parity shards.
///
/// Returns `Ok((healed_payload, healed_parity, shards_repaired))` on success.
pub fn recover_ecc(
    corrupted_payload: &[u8],
    parity_bytes: &[u8],
    expected_payload_len: usize,
    expected_comp_blake3: &[u8; 32],
    record: &EccRecord,
) -> Result<(Vec<u8>, Vec<u8>, usize)> {
    let data_shards = record.data_shards as usize;
    let parity_shards = record.parity_shards as usize;
    let shard_len = record.shard_len as usize;
    let total_shards = data_shards + parity_shards;

    if record.shard_hashes.len() != total_shards {
        return Err(PackboyError::EccRecoveryFailed(
            "ECC metadata shard hash count mismatch".into(),
        ));
    }

    let mut shards: Vec<Option<Vec<u8>>> = Vec::with_capacity(total_shards);
    let mut bad_count = 0usize;

    // Validate each data shard against its BLAKE3 hash.
    for i in 0..data_shards {
        let mut shard = vec![0u8; shard_len];
        let start = i * shard_len;
        if start < corrupted_payload.len() {
            let end = (start + shard_len).min(corrupted_payload.len());
            shard[..end - start].copy_from_slice(&corrupted_payload[start..end]);
        }
        let h = *blake3::hash(&shard).as_bytes();
        if h == record.shard_hashes[i] {
            shards.push(Some(shard));
        } else {
            shards.push(None);
            bad_count += 1;
        }
    }

    // Validate each parity shard against its BLAKE3 hash.
    for p in 0..parity_shards {
        let start = p * shard_len;
        let end = start + shard_len;
        if end <= parity_bytes.len() {
            let shard = parity_bytes[start..end].to_vec();
            let h = *blake3::hash(&shard).as_bytes();
            if h == record.shard_hashes[data_shards + p] {
                shards.push(Some(shard));
            } else {
                shards.push(None);
                bad_count += 1;
            }
        } else {
            shards.push(None);
            bad_count += 1;
        }
    }

    if bad_count > parity_shards {
        return Err(PackboyError::EccRecoveryFailed(format!(
            "{bad_count} shard(s) damaged, exceeding ECC recovery capacity of {parity_shards} shard(s)"
        )));
    }

    let rs = ReedSolomon::new(data_shards, parity_shards).map_err(|e| {
        PackboyError::EccRecoveryFailed(format!("failed to initialize Reed-Solomon decoder: {e}"))
    })?;

    rs.reconstruct(&mut shards)
        .map_err(|e| PackboyError::EccRecoveryFailed(format!("Reed-Solomon reconstruct failed: {e}")))?;

    let mut healed_payload = Vec::with_capacity(expected_payload_len);
    for shard_opt in &shards[..data_shards] {
        let shard = shard_opt.as_ref().unwrap();
        let remaining = expected_payload_len.saturating_sub(healed_payload.len());
        let take = remaining.min(shard.len());
        healed_payload.extend_from_slice(&shard[..take]);
    }

    // Cryptographically verify healed payload!
    let actual_hash = *blake3::hash(&healed_payload).as_bytes();
    if &actual_hash != expected_comp_blake3 {
        return Err(PackboyError::EccRecoveryFailed(
            "reconstructed payload failed BLAKE3 verification".into(),
        ));
    }

    let mut healed_parity = Vec::with_capacity(parity_shards * shard_len);
    for shard_opt in &shards[data_shards..] {
        healed_parity.extend_from_slice(shard_opt.as_ref().unwrap());
    }

    Ok((healed_payload, healed_parity, bad_count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reed_solomon_heals_corrupted_payload_bit_exact() {
        let payload: Vec<u8> = (0..100_000usize).map(|i| ((i * 19) & 0xFF) as u8).collect();
        let hash = *blake3::hash(&payload).as_bytes();

        let (parity, rec) = encode_ecc(&payload, 10).unwrap();
        assert!(rec.parity_shards >= 2);

        // Corrupt 1000 contiguous bytes inside shard #3!
        let mut damaged = payload.clone();
        let corrupt_off = 3 * rec.shard_len as usize + 12;
        for b in &mut damaged[corrupt_off..corrupt_off + 1000] {
            *b ^= 0xFF;
        }
        assert_ne!(*blake3::hash(&damaged).as_bytes(), hash);

        let (healed, _healed_parity, fixed) =
            recover_ecc(&damaged, &parity, payload.len(), &hash, &rec).unwrap();
        assert_eq!(fixed, 1);
        assert_eq!(healed, payload);
    }
}
