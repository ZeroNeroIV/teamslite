use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use thiserror::Error;
use zeroize::Zeroizing;

const AES_256_KEY_LEN: usize = 32;
const GCM_NONCE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("CSPRNG failure")]
    Random,
    #[error("HKDF key derivation failure")]
    Hkdf,
    #[error("invalid nonce length (expected {GCM_NONCE_LEN}, got {0})")]
    NonceLength(usize),
    #[error("AES-GCM seal/open failure")]
    Aead,
}

struct Aes256KeyLen;

impl KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        AES_256_KEY_LEN
    }
}

/// Generates `len` cryptographically secure random bytes (`crypto.getRandomValues`).
pub fn random_bytes(len: usize) -> Result<Vec<u8>, CryptoError> {
    let rng = SystemRandom::new();
    let mut out = vec![0u8; len];
    rng.fill(&mut out).map_err(|_| CryptoError::Random)?;
    Ok(out)
}

fn derive_aes_key(
    base_key: &[u8],
    nonce: &[u8],
    context: &[u8],
) -> Result<Zeroizing<[u8; AES_256_KEY_LEN]>, CryptoError> {
    let salt = Salt::new(HKDF_SHA256, nonce);
    let prk = salt.extract(base_key);
    let info = [context];
    let okm = prk
        .expand(&info, Aes256KeyLen)
        .map_err(|_| CryptoError::Hkdf)?;
    let mut raw = Zeroizing::new([0u8; AES_256_KEY_LEN]);
    okm.fill(raw.as_mut()).map_err(|_| CryptoError::Hkdf)?;
    Ok(raw)
}

/// Encrypts an MSAL `localStorage` entry using HKDF-SHA256 + AES-256-GCM
/// matching `crates/session/assets/unseal.js`.
pub fn seal_msal_entry(
    base_key: &[u8],
    nonce: &[u8],
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if nonce.len() != GCM_NONCE_LEN {
        return Err(CryptoError::NonceLength(nonce.len()));
    }
    let derived = derive_aes_key(base_key, nonce, context)?;
    let unbound = UnboundKey::new(&AES_256_GCM, derived.as_ref()).map_err(|_| CryptoError::Aead)?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_arr = [0u8; GCM_NONCE_LEN];
    nonce_arr.copy_from_slice(nonce);

    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_arr),
        Aad::empty(),
        &mut in_out,
    )
    .map_err(|_| CryptoError::Aead)?;
    Ok(in_out)
}

/// Decrypts an MSAL `localStorage` entry using HKDF-SHA256 + AES-256-GCM,
/// returning a `Zeroizing<Vec<u8>>`.
pub fn unseal_msal_entry(
    base_key: &[u8],
    nonce: &[u8],
    context: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if nonce.len() != GCM_NONCE_LEN {
        return Err(CryptoError::NonceLength(nonce.len()));
    }
    let derived = derive_aes_key(base_key, nonce, context)?;
    let unbound = UnboundKey::new(&AES_256_GCM, derived.as_ref()).map_err(|_| CryptoError::Aead)?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_arr = [0u8; GCM_NONCE_LEN];
    nonce_arr.copy_from_slice(nonce);

    let mut buf = Zeroizing::new(ciphertext_and_tag.to_vec());
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::empty(),
            &mut buf,
        )
        .map_err(|_| CryptoError::Aead)?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_unseal_round_trip_and_reject_tamper() {
        let base_key = random_bytes(32).unwrap();
        let nonce = random_bytes(GCM_NONCE_LEN).unwrap();
        let ctx = b"00000000-0000-0000-0000-000000000001";
        let secret = br#"{"secret":"access-tok"}"#;

        let sealed = seal_msal_entry(&base_key, &nonce, ctx, secret).unwrap();
        let unsealed = unseal_msal_entry(&base_key, &nonce, ctx, &sealed).unwrap();
        assert_eq!(unsealed.as_slice(), secret);

        // Wrong context fails authentication tag check.
        assert!(unseal_msal_entry(&base_key, &nonce, b"wrong-ctx", &sealed).is_err());

        // Tampered ciphertext fails.
        let mut tampered = sealed.clone();
        tampered[0] ^= 0xff;
        assert!(unseal_msal_entry(&base_key, &nonce, ctx, &tampered).is_err());
    }
}
