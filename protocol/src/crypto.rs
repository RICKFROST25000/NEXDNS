//! Authenticated encryption primitive. Session key establishment and nonce
//! allocation are intentionally not implemented here.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("authenticated encryption failed")]
    Authentication,
}

pub fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    ChaCha20Poly1305::new(key.into())
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Authentication)
}

pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    ChaCha20Poly1305::new(key.into())
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticates_ciphertext_and_aad() {
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        let encrypted = encrypt(&key, &nonce, b"header", b"secret").unwrap();
        assert_eq!(
            decrypt(&key, &nonce, b"header", &encrypted).unwrap(),
            b"secret"
        );
        assert_eq!(
            decrypt(&key, &nonce, b"wrong", &encrypted),
            Err(CryptoError::Authentication)
        );
    }
}
