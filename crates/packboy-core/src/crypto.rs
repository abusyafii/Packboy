use crate::error::{PackboyError, Result};
use crate::format::spec::HEADER_SIZE;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

pub const CRYPTO_MAGIC: &[u8; 4] = b"PENC";
pub const CRYPTO_HEADER_SIZE: usize = 64;
pub const KDF_ARGON2ID: u8 = 1;
pub const CIPHER_XCHACHA20_POLY1305: u8 = 1;
pub const AEAD_TAG_LEN: usize = 16;

/// Argon2id key derivation cost parameters stored inside `CryptoHeader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Balanced interactive/archive security: 64 MiB memory, 3 iterations, 1 lane.
    pub const fn standard() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::standard()
    }
}

/// Fixed 64-byte encryption header placed immediately after `PboyHeader` when `FLAG_ENCRYPTED` is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoHeader {
    pub kdf_id: u8,
    pub cipher_id: u8,
    pub argon2_m_kib: u32,
    pub argon2_t_cost: u32,
    pub argon2_p_cost: u32,
    pub salt: [u8; 16],
    pub base_nonce: [u8; 24],
}

impl CryptoHeader {
    pub fn generate(params: KdfParams) -> Result<Self> {
        let mut salt = [0u8; 16];
        let mut base_nonce = [0u8; 24];
        getrandom::getrandom(&mut salt)
            .map_err(|e| PackboyError::Crypto(format!("OS RNG failed for salt: {e}")))?;
        getrandom::getrandom(&mut base_nonce)
            .map_err(|e| PackboyError::Crypto(format!("OS RNG failed for nonce: {e}")))?;
        Ok(Self {
            kdf_id: KDF_ARGON2ID,
            cipher_id: CIPHER_XCHACHA20_POLY1305,
            argon2_m_kib: params.m_cost_kib,
            argon2_t_cost: params.t_cost,
            argon2_p_cost: params.p_cost,
            salt,
            base_nonce,
        })
    }

    pub fn to_bytes(&self) -> [u8; CRYPTO_HEADER_SIZE] {
        let mut buf = [0u8; CRYPTO_HEADER_SIZE];
        buf[0..4].copy_from_slice(CRYPTO_MAGIC);
        buf[4] = self.kdf_id;
        buf[5] = self.cipher_id;
        buf[8..12].copy_from_slice(&self.argon2_m_kib.to_le_bytes());
        buf[12..16].copy_from_slice(&self.argon2_t_cost.to_le_bytes());
        buf[16..20].copy_from_slice(&self.argon2_p_cost.to_le_bytes());
        buf[20..36].copy_from_slice(&self.salt);
        buf[36..60].copy_from_slice(&self.base_nonce);
        buf
    }

    pub fn from_bytes(buf: &[u8; CRYPTO_HEADER_SIZE]) -> Option<Self> {
        if &buf[0..4] != CRYPTO_MAGIC {
            return None;
        }
        let kdf_id = buf[4];
        let cipher_id = buf[5];
        if kdf_id != KDF_ARGON2ID || cipher_id != CIPHER_XCHACHA20_POLY1305 {
            return None;
        }
        let argon2_m_kib = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let argon2_t_cost = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        let argon2_p_cost = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        if argon2_m_kib < 8 || argon2_t_cost == 0 || argon2_p_cost == 0 {
            return None;
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&buf[20..36]);
        let mut base_nonce = [0u8; 24];
        base_nonce.copy_from_slice(&buf[36..60]);
        Some(Self {
            kdf_id,
            cipher_id,
            argon2_m_kib,
            argon2_t_cost,
            argon2_p_cost,
            salt,
            base_nonce,
        })
    }
}

/// Authenticated archive cipher (Argon2id master key + domain-separated XChaCha20-Poly1305).
///
/// Binds both `PboyHeader` and `CryptoHeader` as AEAD Associated Data (AAD) so any header
/// tampering or superblock reordering is detected cryptographically.
pub struct ArchiveCipher {
    master_key: Zeroizing<[u8; 32]>,
    base_nonce: [u8; 24],
    header_bytes: [u8; HEADER_SIZE],
    crypto_header_bytes: [u8; CRYPTO_HEADER_SIZE],
}

impl ArchiveCipher {
    pub fn derive_new(
        password: &[u8],
        header_bytes: [u8; HEADER_SIZE],
        params: KdfParams,
    ) -> Result<(CryptoHeader, Self)> {
        if password.is_empty() {
            return Err(PackboyError::Crypto(
                "encryption password cannot be empty".into(),
            ));
        }
        let crypto_hdr = CryptoHeader::generate(params)?;
        let cipher = Self::derive_from_header(password, header_bytes, &crypto_hdr)?;
        Ok((crypto_hdr, cipher))
    }

    pub fn derive_from_header(
        password: &[u8],
        header_bytes: [u8; HEADER_SIZE],
        crypto_hdr: &CryptoHeader,
    ) -> Result<Self> {
        if password.is_empty() {
            return Err(PackboyError::PasswordRequired);
        }
        let params = Params::new(
            crypto_hdr.argon2_m_kib,
            crypto_hdr.argon2_t_cost,
            crypto_hdr.argon2_p_cost,
            Some(32),
        )
        .map_err(|e| PackboyError::Crypto(format!("invalid Argon2id parameters: {e}")))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(password, &crypto_hdr.salt, key.as_mut())
            .map_err(|e| PackboyError::Crypto(format!("Argon2id key derivation failed: {e}")))?;

        Ok(Self {
            master_key: key,
            base_nonce: crypto_hdr.base_nonce,
            header_bytes,
            crypto_header_bytes: crypto_hdr.to_bytes(),
        })
    }

    fn superblock_nonce(&self, sb_id: u32) -> [u8; 24] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"PBOY-NONCE-SB-V1");
        hasher.update(&self.base_nonce);
        hasher.update(&sb_id.to_le_bytes());
        let out = hasher.finalize();
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&out.as_bytes()[..24]);
        nonce
    }

    fn footer_nonce(&self) -> [u8; 24] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"PBOY-NONCE-FOOTER-V1");
        hasher.update(&self.base_nonce);
        let out = hasher.finalize();
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&out.as_bytes()[..24]);
        nonce
    }

    fn superblock_aad(&self, sb_id: u32) -> [u8; 10 + HEADER_SIZE + CRYPTO_HEADER_SIZE + 4] {
        let mut aad = [0u8; 10 + HEADER_SIZE + CRYPTO_HEADER_SIZE + 4];
        aad[0..10].copy_from_slice(b"PBOY-SB-V1");
        aad[10..10 + HEADER_SIZE].copy_from_slice(&self.header_bytes);
        aad[10 + HEADER_SIZE..10 + HEADER_SIZE + CRYPTO_HEADER_SIZE]
            .copy_from_slice(&self.crypto_header_bytes);
        aad[10 + HEADER_SIZE + CRYPTO_HEADER_SIZE..].copy_from_slice(&sb_id.to_le_bytes());
        aad
    }

    fn footer_aad(&self) -> [u8; 14 + HEADER_SIZE + CRYPTO_HEADER_SIZE] {
        let mut aad = [0u8; 14 + HEADER_SIZE + CRYPTO_HEADER_SIZE];
        aad[0..14].copy_from_slice(b"PBOY-FOOTER-V1");
        aad[14..14 + HEADER_SIZE].copy_from_slice(&self.header_bytes);
        aad[14 + HEADER_SIZE..].copy_from_slice(&self.crypto_header_bytes);
        aad
    }

    pub fn encrypt_superblock(&self, sb_id: u32, plaintext: &[u8]) -> Result<Vec<u8>> {
        let aead = XChaCha20Poly1305::new(self.master_key.as_ref().into());
        let nonce = self.superblock_nonce(sb_id);
        let aad = self.superblock_aad(sb_id);
        aead.encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| PackboyError::Crypto("XChaCha20-Poly1305 superblock encryption failed".into()))
    }

    pub fn decrypt_superblock(&self, sb_id: u32, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let aead = XChaCha20Poly1305::new(self.master_key.as_ref().into());
        let nonce = self.superblock_nonce(sb_id);
        let aad = self.superblock_aad(sb_id);
        aead.decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| PackboyError::DecryptionFailed)
    }

    pub fn encrypt_footer(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let aead = XChaCha20Poly1305::new(self.master_key.as_ref().into());
        let nonce = self.footer_nonce();
        let aad = self.footer_aad();
        aead.encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| PackboyError::Crypto("XChaCha20-Poly1305 footer encryption failed".into()))
    }

    pub fn decrypt_footer(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let aead = XChaCha20Poly1305::new(self.master_key.as_ref().into());
        let nonce = self.footer_nonce();
        let aad = self.footer_aad();
        aead.decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| PackboyError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_params() -> KdfParams {
        KdfParams {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn crypto_header_roundtrip() {
        let hdr = CryptoHeader::generate(fast_params()).unwrap();
        let bytes = hdr.to_bytes();
        let parsed = CryptoHeader::from_bytes(&bytes).unwrap();
        assert_eq!(hdr, parsed);
    }

    #[test]
    fn superblock_and_footer_aead_roundtrip_and_tamper_detection() {
        let header_bytes = [0x11u8; HEADER_SIZE];
        let (chdr, cipher) =
            ArchiveCipher::derive_new(b"s3cr3t-pass", header_bytes, fast_params()).unwrap();

        let pt = b"Confidential compressed payload bytes for Packboy v2!";
        let ct = cipher.encrypt_superblock(7, pt).unwrap();
        assert_ne!(ct.as_slice(), pt);
        assert_eq!(ct.len(), pt.len() + AEAD_TAG_LEN);

        // Decryption with correct key & superblock id succeeds.
        let dec = cipher.decrypt_superblock(7, &ct).unwrap();
        assert_eq!(dec, pt);

        // Swapping superblock id MUST fail AEAD auth.
        assert!(matches!(
            cipher.decrypt_superblock(8, &ct),
            Err(PackboyError::DecryptionFailed)
        ));

        // Wrong password MUST fail AEAD auth.
        let wrong_cipher =
            ArchiveCipher::derive_from_header(b"wrong-pass", header_bytes, &chdr).unwrap();
        assert!(matches!(
            wrong_cipher.decrypt_superblock(7, &ct),
            Err(PackboyError::DecryptionFailed)
        ));

        // Footer encryption & tampered AAD header detection.
        let f_ct = cipher.encrypt_footer(b"index-bytes").unwrap();
        assert_eq!(cipher.decrypt_footer(&f_ct).unwrap(), b"index-bytes");

        let mut tampered_header = header_bytes;
        tampered_header[0] ^= 0x01;
        let tampered_cipher =
            ArchiveCipher::derive_from_header(b"s3cr3t-pass", tampered_header, &chdr).unwrap();
        assert!(matches!(
            tampered_cipher.decrypt_footer(&f_ct),
            Err(PackboyError::DecryptionFailed)
        ));
    }
}
