use wasm_bindgen::prelude::*;

use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

#[wasm_bindgen]
pub fn private_key_to_address(hex_key: &str) -> String {
    let key_bytes: Vec<u8> = hex::decode(hex_key).expect("invalid hex string");
    assert!(key_bytes.len() == 32, "key must be 32 bytes");

    let secret_key = SecretKey::from_slice(&key_bytes).expect("invalid private key");
    let public_key = secret_key.public_key();
    let pub_key_bytes = public_key.to_encoded_point(true);
    let pub_key_bytes = pub_key_bytes.as_bytes();

    let sha256_hash = Sha256::digest(pub_key_bytes);
    let ripemd_hash = Ripemd160::digest(&sha256_hash);

    let mut payload = vec![0x00u8];
    payload.extend_from_slice(&ripemd_hash);
    bs58::encode(payload).with_check().into_string()
}

/// Search a batch of consecutive keys starting from `start_key_hex`.
/// Compares the compressed legacy address against `target_address`.
/// Returns the matching private key hex if found, or null if the batch is exhausted.
#[wasm_bindgen]
pub fn search_batch(start_key_hex: &str, target_address: &str, batch_size: u32) -> Option<String> {
    let mut key_bytes: [u8; 32] = {
        let v = hex::decode(start_key_hex).expect("invalid hex");
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&v);
        arr
    };

    // Decode the target address once to get the raw 20-byte pubkey hash
    let target_decoded = bs58::decode(target_address)
        .with_check(None)
        .into_vec()
        .expect("invalid base58check address");
    let target_hash: &[u8] = &target_decoded[1..]; // skip version byte

    for _ in 0..batch_size {
        if let Ok(secret_key) = SecretKey::from_slice(&key_bytes) {
            let public_key = secret_key.public_key();
            let pub_encoded = public_key.to_encoded_point(true);
            let pub_bytes = pub_encoded.as_bytes();

            let sha256_hash = Sha256::digest(pub_bytes);
            let ripemd_hash = Ripemd160::digest(&sha256_hash);

            if ripemd_hash.as_slice() == target_hash {
                return Some(hex::encode(key_bytes));
            }
        }

        increment_key(&mut key_bytes);
    }

    None
}

fn increment_key(bytes: &mut [u8; 32]) {
    for i in (0..32).rev() {
        bytes[i] = bytes[i].wrapping_add(1);
        if bytes[i] != 0 {
            return;
        }
    }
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
