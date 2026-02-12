use wasm_bindgen::prelude::*;

use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

#[wasm_bindgen]
pub fn private_key_to_address(hex_key: &str) -> String {
    // 1. Decode 64-char hex → 32 bytes
    let key_bytes: Vec<u8> = hex::decode(hex_key).expect("invalid hex string");
    assert!(key_bytes.len() == 32, "key must be 32 bytes");

    // 2. Derive compressed public key (33 bytes)
    let secret_key = SecretKey::from_slice(&key_bytes).expect("invalid private key");
    let public_key = secret_key.public_key();
    let pub_key_bytes = public_key.to_encoded_point(true); // compressed
    let pub_key_bytes = pub_key_bytes.as_bytes();

    // 3. SHA-256 the public key bytes
    let sha256_hash = Sha256::digest(pub_key_bytes);

    // 4. RIPEMD-160 the SHA-256 result (= 20-byte pubkey hash)
    let ripemd_hash = Ripemd160::digest(&sha256_hash);

    // 5. Prepend version byte 0x00 (mainnet) and Base58Check encode
    let mut payload = vec![0x00u8];
    payload.extend_from_slice(&ripemd_hash);
    bs58::encode(payload).with_check().into_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_known_vector() {
        let address = private_key_to_address(
            "0000000000000000000000000000000000000000000000000000000000000001",
        );
        assert_eq!(address, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
    }
}
