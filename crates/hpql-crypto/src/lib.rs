#![forbid(unsafe_code)]

//! Cryptographic primitives for `hpql`:
//! - Authenticated encryption at rest (`XChaCha20-Poly1305`) with page-index AAD binding.
//! - Password hashing and verification (`Argon2id`) for MariaDB-style user authentication.

use argon2::password_hash::rand_core::RngCore;
use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use blake2::{Blake2bMac, digest::Mac, digest::consts::U32};
use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::{
    Key, Tag, XChaCha20Poly1305, XNonce,
    aead::{AeadCore, AeadInPlace, KeyInit},
};
use hpql_core::HpqlError;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Size of a 256-bit master encryption key in bytes.
pub const MASTER_KEY_LEN: usize = 32;
/// Size of an `XChaCha20-Poly1305` nonce in bytes.
pub const NONCE_LEN: usize = 24;
/// Size of a `Poly1305` authentication tag in bytes.
pub const TAG_LEN: usize = 16;

/// Fills `dest` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_random(dest: &mut [u8]) {
    OsRng.fill_bytes(dest);
}

/// Streaming AEAD encryptor used for authenticated backup archives.
pub type ArchiveEncryptor = EncryptorBE32<XChaCha20Poly1305>;
/// Streaming AEAD decryptor used for authenticated backup archives.
pub type ArchiveDecryptor = DecryptorBE32<XChaCha20Poly1305>;

/// A 256-bit encryption key that is automatically zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; MASTER_KEY_LEN]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    /// Constructs a [`MasterKey`] from raw 32-byte key material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Explicitly creates an independent zeroizing copy of this key.
    #[must_use]
    pub const fn duplicate(&self) -> Self {
        Self(self.0)
    }

    /// Generates a fresh cryptographically random 256-bit master key.
    #[must_use]
    pub fn generate() -> Self {
        let mut raw = [0u8; MASTER_KEY_LEN];
        OsRng.fill_bytes(&mut raw);
        Self(raw)
    }

    /// Derives a 256-bit [`MasterKey`] from a user passphrase and a per-database salt
    /// using `Argon2id`. `salt` must be at least 8 bytes.
    pub fn derive_from_passphrase(passphrase: &[u8], salt: &[u8]) -> Result<Self, HpqlError> {
        if salt.len() < 8 {
            return Err(HpqlError::Crypto(
                "passphrase KDF salt must be at least 8 bytes".to_owned(),
            ));
        }
        let mut raw = [0u8; MASTER_KEY_LEN];
        Argon2::default()
            .hash_password_into(passphrase, salt, &mut raw)
            .map_err(|e| HpqlError::Crypto(format!("argon2id key derivation failed: {e}")))?;
        Ok(Self(raw))
    }

    /// Derives a domain-separated 256-bit subkey via keyed `BLAKE2b-256`.
    #[must_use]
    pub fn derive_subkey(&self, domain: &[u8]) -> Self {
        let mut mac = Blake2bMac::<U32>::new_with_salt_and_personal(&self.0, &[], &[])
            .unwrap_or_else(|_| unreachable!("32-byte key is always valid for BLAKE2b-256"));
        let len = u32::try_from(domain.len()).unwrap_or(u32::MAX);
        mac.update(&len.to_le_bytes());
        mac.update(domain);
        let mut tag = mac.finalize().into_bytes();
        let mut raw = [0u8; MASTER_KEY_LEN];
        raw.copy_from_slice(&tag);
        tag.zeroize();
        Self(raw)
    }

    /// Read exactly one fixed-size key without buffering the rest of the input.
    pub fn read_from(mut reader: impl std::io::Read) -> std::io::Result<Self> {
        let mut key = Self([0; MASTER_KEY_LEN]);
        reader.read_exact(&mut key.0)?;
        if reader.read(&mut [0])? != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "expected exactly 32 bytes of key material",
            ));
        }
        Ok(key)
    }

    pub fn write_to(&self, mut writer: impl std::io::Write) -> std::io::Result<()> {
        writer.write_all(&self.0)
    }

    /// Start a new `RustCrypto` STREAM with a random 19-byte nonce prefix (legacy `HPQLBAK2`/`3` key).
    pub fn archive_encryptor(
        &self,
    ) -> Result<([u8; 19], EncryptorBE32<XChaCha20Poly1305>), HpqlError> {
        let mut nonce = [0; 19];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|e| HpqlError::Crypto(format!("archive nonce generation failed: {e}")))?;
        Ok((nonce, EncryptorBE32::new(self.as_key(), (&nonce).into())))
    }

    /// Start a domain-separated `RustCrypto` STREAM encrypted with a KDF-derived subkey.
    pub fn archive_encryptor_with_domain(
        &self,
        domain: &[u8],
    ) -> Result<([u8; 19], EncryptorBE32<XChaCha20Poly1305>), HpqlError> {
        let subkey = self.derive_subkey(domain);
        subkey.archive_encryptor()
    }

    /// Start a domain-separated `HPQLBAK4` STREAM encrypted with a KDF-derived subkey.
    pub fn archive_encryptor_v4(
        &self,
    ) -> Result<([u8; 19], EncryptorBE32<XChaCha20Poly1305>), HpqlError> {
        self.archive_encryptor_with_domain(b"hpql-backup-v4")
    }

    /// Legacy `HPQLBAK2`/`3` archive decryptor using the raw master key.
    pub fn archive_decryptor(&self, nonce: &[u8; 19]) -> DecryptorBE32<XChaCha20Poly1305> {
        DecryptorBE32::new(self.as_key(), nonce.into())
    }

    /// Domain-separated `RustCrypto` STREAM decryptor using a KDF-derived subkey.
    pub fn archive_decryptor_with_domain(
        &self,
        domain: &[u8],
        nonce: &[u8; 19],
    ) -> DecryptorBE32<XChaCha20Poly1305> {
        let subkey = self.derive_subkey(domain);
        subkey.archive_decryptor(nonce)
    }

    /// Domain-separated `HPQLBAK4` archive decryptor using the KDF-derived subkey.
    pub fn archive_decryptor_v4(&self, nonce: &[u8; 19]) -> DecryptorBE32<XChaCha20Poly1305> {
        self.archive_decryptor_with_domain(b"hpql-backup-v4", nonce)
    }

    fn as_key(&self) -> &Key {
        Key::from_slice(&self.0)
    }
}

/// Authenticated page cipher for encryption at rest.
///
/// Binds every encrypted page to its `page_id` via Additional Authenticated Data (AAD),
/// preventing silent corruption, tampering, or page-swap attacks on disk.
pub struct PageCipher {
    cipher: XChaCha20Poly1305,
    aad_prefix: Option<[u8; 18]>,
}

impl std::fmt::Debug for PageCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PageCipher([REDACTED])")
    }
}

impl PageCipher {
    /// Creates a legacy v1 [`PageCipher`] from a [`MasterKey`] (for `HPQLENC1` / `HPQLBAK1`).
    #[must_use]
    pub fn new(master_key: &MasterKey) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(master_key.as_key()),
            aad_prefix: None,
        }
    }

    /// Creates a domain-separated v2 [`PageCipher`] bound to a per-database `db_id`.
    #[must_use]
    pub fn new_v2(master_key: &MasterKey, domain: &[u8], db_id: [u8; 16]) -> Self {
        let subkey = master_key.derive_subkey(domain);
        let mut prefix = [0u8; 18];
        prefix[0] = b'V';
        prefix[1] = 2;
        prefix[2..].copy_from_slice(&db_id);
        Self {
            cipher: XChaCha20Poly1305::new(subkey.as_key()),
            aad_prefix: Some(prefix),
        }
    }

    /// Encrypts `plaintext` with arbitrary caller-supplied `aad` directly into fixed slice `out`
    /// (`out.len()` must equal `NONCE_LEN + plaintext.len() + TAG_LEN`), with zero heap allocs.
    pub fn encrypt_authenticated_into_slice(
        &self,
        aad: &[u8],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(), HpqlError> {
        let expected = NONCE_LEN + plaintext.len() + TAG_LEN;
        if out.len() != expected {
            return Err(HpqlError::Crypto(
                "invalid sealed page buffer length".to_owned(),
            ));
        }
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        out[..NONCE_LEN].copy_from_slice(nonce.as_slice());
        let ct_end = NONCE_LEN + plaintext.len();
        out[NONCE_LEN..ct_end].copy_from_slice(plaintext);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, aad, &mut out[NONCE_LEN..ct_end])
            .map_err(|_| HpqlError::Crypto("page encryption failed".to_owned()))?;
        out[ct_end..].copy_from_slice(tag.as_slice());
        Ok(())
    }

    /// Decrypts `sealed` with arbitrary caller-supplied `aad` directly into fixed slice `out`
    /// (`out.len()` must equal `sealed.len() - NONCE_LEN - TAG_LEN`), with zero heap allocs.
    pub fn decrypt_authenticated_into_slice(
        &self,
        aad: &[u8],
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<(), HpqlError> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(HpqlError::Crypto("sealed page truncated".to_owned()));
        }
        let plain_len = sealed.len() - NONCE_LEN - TAG_LEN;
        if out.len() != plain_len {
            return Err(HpqlError::Crypto(
                "invalid plaintext page buffer length".to_owned(),
            ));
        }
        let (nonce_bytes, rest) = sealed.split_at(NONCE_LEN);
        let (ct, tag_bytes) = rest.split_at(plain_len);
        out.copy_from_slice(ct);
        self.cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce_bytes),
                aad,
                out,
                Tag::from_slice(tag_bytes),
            )
            .map_err(|_| HpqlError::Crypto("page authentication failed".to_owned()))
    }

    /// Encrypts `plaintext` with arbitrary caller-supplied `aad`, appending
    /// `nonce || ciphertext || tag` directly into `out` in place (zero intermediate buffers).
    pub fn encrypt_authenticated_into(
        &self,
        aad: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), HpqlError> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        out.reserve(NONCE_LEN + plaintext.len() + TAG_LEN);
        out.extend_from_slice(nonce.as_slice());
        let ct_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, aad, &mut out[ct_start..])
            .map_err(|_| HpqlError::Crypto("page encryption failed".to_owned()))?;
        out.extend_from_slice(tag.as_slice());
        Ok(())
    }

    /// Encrypts `plaintext` with arbitrary caller-supplied `aad`, returning `nonce || ciphertext || tag`.
    pub fn encrypt_authenticated(
        &self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, HpqlError> {
        let mut out = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
        self.encrypt_authenticated_into(aad, plaintext, &mut out)?;
        Ok(out)
    }

    /// Decrypts and authenticates ciphertext produced by [`Self::encrypt_authenticated`],
    /// writing plaintext into `out` (reusing its backing allocation).
    pub fn decrypt_authenticated_into(
        &self,
        aad: &[u8],
        sealed: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), HpqlError> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(HpqlError::Crypto("sealed page truncated".to_owned()));
        }
        let (nonce_bytes, rest) = sealed.split_at(NONCE_LEN);
        let (ct, tag_bytes) = rest.split_at(rest.len() - TAG_LEN);
        let nonce = XNonce::from_slice(nonce_bytes);
        let tag = Tag::from_slice(tag_bytes);
        out.clear();
        out.extend_from_slice(ct);
        if self.cipher.decrypt_in_place_detached(nonce, aad, out, tag).is_err() {
            out.clear();
            return Err(HpqlError::Crypto("page authentication failed".to_owned()));
        }
        Ok(())
    }

    /// Decrypts and authenticates ciphertext produced by [`Self::encrypt_authenticated`].
    pub fn decrypt_authenticated(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, HpqlError> {
        let mut out = Vec::with_capacity(sealed.len().saturating_sub(NONCE_LEN + TAG_LEN));
        self.decrypt_authenticated_into(aad, sealed, &mut out)?;
        Ok(out)
    }

    fn page_aad(&self, page_id: u64) -> ([u8; 26], usize) {
        let mut buf = [0u8; 26];
        if let Some(prefix) = self.aad_prefix {
            buf[..18].copy_from_slice(&prefix);
            buf[18..26].copy_from_slice(&page_id.to_le_bytes());
            (buf, 26)
        } else {
            buf[..8].copy_from_slice(&page_id.to_le_bytes());
            (buf, 8)
        }
    }

    /// Encrypts `plaintext` bound to `page_id` (and `db_id` in v2), appending
    /// `nonce || ciphertext || tag` directly into `out`.
    pub fn encrypt_page_into(
        &self,
        page_id: u64,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), HpqlError> {
        let (aad, len) = self.page_aad(page_id);
        self.encrypt_authenticated_into(&aad[..len], plaintext, out)
    }

    /// Encrypts `[flag] || body` bound to `page_id` directly into `out` without allocating
    /// an intermediate combined plaintext buffer.
    pub fn encrypt_page_with_flag_into(
        &self,
        page_id: u64,
        flag: u8,
        body: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), HpqlError> {
        let (aad, aad_len) = self.page_aad(page_id);
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        out.reserve(NONCE_LEN + 1 + body.len() + TAG_LEN);
        out.extend_from_slice(nonce.as_slice());
        let ct_start = out.len();
        out.push(flag);
        out.extend_from_slice(body);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, &aad[..aad_len], &mut out[ct_start..])
            .map_err(|_| HpqlError::Crypto("page encryption failed".to_owned()))?;
        out.extend_from_slice(tag.as_slice());
        Ok(())
    }

    /// Encrypts `plaintext` bound to `page_id` directly into fixed slice `out`
    /// (`out.len()` must equal `NONCE_LEN + plaintext.len() + TAG_LEN`), with zero heap allocs.
    pub fn encrypt_page_into_slice(
        &self,
        page_id: u64,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<(), HpqlError> {
        let expected = NONCE_LEN + plaintext.len() + TAG_LEN;
        if out.len() != expected {
            return Err(HpqlError::Crypto("invalid sealed page buffer length".to_owned()));
        }
        let (aad, aad_len) = self.page_aad(page_id);
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        out[..NONCE_LEN].copy_from_slice(nonce.as_slice());
        let ct_end = NONCE_LEN + plaintext.len();
        out[NONCE_LEN..ct_end].copy_from_slice(plaintext);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, &aad[..aad_len], &mut out[NONCE_LEN..ct_end])
            .map_err(|_| HpqlError::Crypto("page encryption failed".to_owned()))?;
        out[ct_end..].copy_from_slice(tag.as_slice());
        Ok(())
    }

    /// Decrypts `sealed` bound to `page_id` directly into fixed slice `out`
    /// (`out.len()` must equal `sealed.len() - NONCE_LEN - TAG_LEN`), with zero heap allocs.
    pub fn decrypt_page_into_slice(
        &self,
        page_id: u64,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<(), HpqlError> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(HpqlError::Crypto("sealed page truncated".to_owned()));
        }
        let plain_len = sealed.len() - NONCE_LEN - TAG_LEN;
        if out.len() != plain_len {
            return Err(HpqlError::Crypto("invalid plaintext page buffer length".to_owned()));
        }
        let (aad, aad_len) = self.page_aad(page_id);
        let (nonce_bytes, rest) = sealed.split_at(NONCE_LEN);
        let (ct, tag_bytes) = rest.split_at(plain_len);
        out.copy_from_slice(ct);
        self.cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce_bytes),
                &aad[..aad_len],
                out,
                Tag::from_slice(tag_bytes),
            )
            .map_err(|_| HpqlError::Crypto("page authentication failed".to_owned()))
    }

    /// Encrypts `plaintext` bound to `page_id` (and `db_id` in v2), returning `nonce || ciphertext || tag`.
    pub fn encrypt_page(&self, page_id: u64, plaintext: &[u8]) -> Result<Vec<u8>, HpqlError> {
        let (aad, len) = self.page_aad(page_id);
        self.encrypt_authenticated(&aad[..len], plaintext)
    }

    /// Decrypts and authenticates a page previously produced by [`Self::encrypt_page`] into `out`.
    pub fn decrypt_page_into(
        &self,
        page_id: u64,
        sealed: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), HpqlError> {
        let (aad, len) = self.page_aad(page_id);
        self.decrypt_authenticated_into(&aad[..len], sealed, out)
    }

    /// Decrypts and authenticates a page previously produced by [`Self::encrypt_page`].
    pub fn decrypt_page(&self, page_id: u64, sealed: &[u8]) -> Result<Vec<u8>, HpqlError> {
        let (aad, len) = self.page_aad(page_id);
        self.decrypt_authenticated(&aad[..len], sealed)
    }
}

/// Hashes a user password using `Argon2id` with a fresh random salt.
pub fn hash_password(password: &str) -> Result<String, HpqlError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| HpqlError::Crypto(format!("password hashing failed: {e}")))
}

/// Verifies a plaintext password against a stored `Argon2id` PHC string.
pub fn verify_password(password: &str, stored_hash: &str) -> Result<bool, HpqlError> {
    let parsed = PasswordHash::new(stored_hash)
        .map_err(|e| HpqlError::Crypto(format!("invalid password hash: {e}")))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// Generates a cryptographically random 128-bit database identifier for domain-bound AAD.
pub fn random_db_id() -> Result<[u8; 16], HpqlError> {
    let mut id = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut id)
        .map_err(|e| HpqlError::Crypto(format!("db_id generation failed: {e}")))?;
    Ok(id)
}

/// Generates a cryptographically random non-zero 128-bit archive identifier for backup lineage.
///
/// The all-zero identifier is reserved as a sentinel for legacy `HPQLBAK1`–`HPQLBAK4` archives
/// that did not carry an embedded archive identifier.
pub fn random_archive_id() -> Result<[u8; 16], HpqlError> {
    let mut id = [0u8; 16];
    loop {
        OsRng
            .try_fill_bytes(&mut id)
            .map_err(|e| HpqlError::Crypto(format!("archive_id generation failed: {e}")))?;
        if id != [0u8; 16] {
            return Ok(id);
        }
    }
}

/// A fresh, non-NUL challenge for one local `MySQL` handshake.
pub fn mysql_challenge() -> Result<[u8; 20], HpqlError> {
    let mut challenge = [0; 20];
    loop {
        OsRng
            .try_fill_bytes(&mut challenge)
            .map_err(|e| HpqlError::Crypto(format!("challenge generation failed: {e}")))?;
        if !challenge.contains(&0) {
            return Ok(challenge);
        }
    }
}

/// Computes the 20-byte `mysql_native_password` double-SHA1 verifier (`SHA1(SHA1(password))`).
///
/// Stored alongside the primary `Argon2id` hash inside the encrypted catalog so `MySQL` /
/// `MariaDB` wire clients can authenticate directly against `hpqld`'s user table without
/// storing plaintext passwords or maintaining separate bridge credential files.
#[must_use]
pub fn mysql_native_hash(password: &str) -> [u8; 20] {
    let mut stage1 = Sha1::digest(password.as_bytes());
    let stage2 = Sha1::digest(stage1);
    stage1.zeroize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&stage2);
    out
}

/// Constant-time verification of a `mysql_native_password` client scramble against
/// a stored `stage2 = SHA1(SHA1(password))` digest and the 20-byte handshake `salt`.
#[must_use]
pub fn verify_mysql_native_scramble(stage2: &[u8; 20], salt: &[u8], scramble: &[u8]) -> bool {
    if salt.len() != 20 || scramble.len() != 20 {
        return false;
    }
    let mut mask_hasher = Sha1::new();
    mask_hasher.update(salt);
    mask_hasher.update(stage2);
    let mask = mask_hasher.finalize();

    let mut candidate_stage1 = [0u8; 20];
    for i in 0..20 {
        candidate_stage1[i] = scramble[i] ^ mask[i];
    }
    let candidate_stage2 = Sha1::digest(candidate_stage1);
    candidate_stage1.zeroize();
    bool::from(candidate_stage2[..].ct_eq(stage2))
}

/// Keyed `BLAKE2b-256` MAC hasher for short-lived verified-credential caching.
///
/// Uses an ephemeral per-process 256-bit key (zeroized on drop) and length-prefixed
/// domain separation across `(username, host, stored_hash, password)` so plaintext
/// passwords are never stored in memory and any password rotation invalidates cache hits.
pub struct AuthTokenHasher {
    key: MasterKey,
}

impl std::fmt::Debug for AuthTokenHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthTokenHasher([REDACTED])")
    }
}

impl AuthTokenHasher {
    /// Creates a new hasher keyed with a fresh cryptographically random 256-bit secret.
    #[must_use]
    pub fn new_ephemeral() -> Self {
        Self {
            key: MasterKey::generate(),
        }
    }

    /// Derives a 32-byte keyed `BLAKE2b-256` cache token for a verified credential tuple.
    #[must_use]
    pub fn derive_token(
        &self,
        username: &str,
        host: &str,
        stored_hash: &str,
        password: &str,
    ) -> [u8; 32] {
        let mut mac = Blake2bMac::<U32>::new_with_salt_and_personal(&self.key.0, &[], &[])
            .unwrap_or_else(|_| unreachable!("32-byte key is always valid for BLAKE2b-256"));
        for field in [username, host, stored_hash, password] {
            let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
            mac.update(&len.to_le_bytes());
            mac.update(field.as_bytes());
        }
        let tag = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&tag);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_cipher_round_trip_and_tamper_detection() -> Result<(), HpqlError> {
        let key = MasterKey::generate();
        let cipher = PageCipher::new(&key);

        let plaintext = b"hpql encrypted page payload";
        let mut sealed = cipher.encrypt_page(42, plaintext)?;
        let decrypted = cipher.decrypt_page(42, &sealed)?;
        assert_eq!(decrypted, plaintext);

        // Wrong page_id (page-swap attack) must fail authentication.
        assert!(cipher.decrypt_page(43, &sealed).is_err());

        // Single bit flip must fail authentication.
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(cipher.decrypt_page(42, &sealed).is_err());
        Ok(())
    }

    #[test]
    fn argon2_password_round_trip() -> Result<(), HpqlError> {
        let hash = hash_password("correct-horse-battery-staple")?;
        assert!(verify_password("correct-horse-battery-staple", &hash)?);
        assert!(!verify_password("wrong-password", &hash)?);
        Ok(())
    }

    #[test]
    fn auth_token_hasher_domain_separates_and_rotates_with_hash() {
        let h1 = AuthTokenHasher::new_ephemeral();
        let h2 = AuthTokenHasher::new_ephemeral();
        let t1 = h1.derive_token("root", "%", "phc1", "secret");
        assert_eq!(t1, h1.derive_token("root", "%", "phc1", "secret"));
        // Password change or stored-hash rotation invalidates token immediately.
        assert_ne!(t1, h1.derive_token("root", "%", "phc2", "secret"));
        assert_ne!(t1, h1.derive_token("root", "%", "phc1", "wrong"));
        // Length-prefixed domain separation prevents boundary collisions.
        assert_ne!(
            h1.derive_token("ab", "c", "h", "p"),
            h1.derive_token("a", "bc", "h", "p")
        );
        // Ephemeral process keys produce distinct tokens.
        assert_ne!(t1, h2.derive_token("root", "%", "phc1", "secret"));
    }

    #[test]
    fn kdf_subkeys_and_v2_page_cipher_domain_separate() -> Result<(), HpqlError> {
        let key = MasterKey::generate();
        let db_a = random_db_id()?;
        let db_b = random_db_id()?;
        assert_ne!(db_a, db_b);
        let c_a = PageCipher::new_v2(&key, b"domain-a", db_a);
        let c_b = PageCipher::new_v2(&key, b"domain-a", db_b);
        let c_d = PageCipher::new_v2(&key, b"domain-b", db_a);

        let sealed = c_a.encrypt_page(7, b"secret-block")?;
        assert_eq!(c_a.decrypt_page(7, &sealed)?, b"secret-block");
        assert!(c_b.decrypt_page(7, &sealed).is_err());
        assert!(c_d.decrypt_page(7, &sealed).is_err());
        assert!(c_a.decrypt_page(8, &sealed).is_err());
        Ok(())
    }

    #[test]
    fn passphrase_kdf_is_deterministic_and_salted() -> Result<(), HpqlError> {
        let salt_a = b"HPQL-KDF1-0123456789abcdef";
        let salt_b = b"HPQL-KDF1-fedcba9876543210";
        let k1 = MasterKey::derive_from_passphrase(b"correct-horse", salt_a)?;
        let k2 = MasterKey::derive_from_passphrase(b"correct-horse", salt_a)?;
        let k3 = MasterKey::derive_from_passphrase(b"wrong-horse", salt_a)?;
        let k4 = MasterKey::derive_from_passphrase(b"correct-horse", salt_b)?;

        let sealed = PageCipher::new(&k1).encrypt_page(1, b"hello")?;
        assert_eq!(PageCipher::new(&k2).decrypt_page(1, &sealed)?, b"hello");
        assert!(PageCipher::new(&k3).decrypt_page(1, &sealed).is_err());
        assert!(PageCipher::new(&k4).decrypt_page(1, &sealed).is_err());
        assert!(MasterKey::derive_from_passphrase(b"pw", b"short").is_err());
        Ok(())
    }
}
