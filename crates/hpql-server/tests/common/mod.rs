#![forbid(unsafe_code)]

pub(super) fn native_response(challenge: &[u8; 20], password: &str) -> [u8; 20] {
    use sha1::{Digest, Sha1};
    let stage1 = Sha1::digest(password.as_bytes());
    let mut h = Sha1::new();
    h.update(challenge);
    h.update(hpql_crypto::mysql_native_hash(password));
    let mask = h.finalize();
    std::array::from_fn(|i| stage1[i] ^ mask[i])
}
