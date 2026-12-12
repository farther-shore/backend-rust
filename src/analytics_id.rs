use crate::names;
use sha2::{Digest as _, Sha256};
pub(crate) fn encode(mut value: u128) -> String {
    let mut bytes = [b'0'; 26];
    for byte in bytes.iter_mut().rev() {
        *byte = names::EVENT_BASE32[(value & 31) as usize];
        value >>= 5;
    }
    bytes.iter().map(|b| char::from(*b)).collect()
}
pub(crate) fn derive(domain: &str, name: &str, key: &str) -> String {
    let canonical = format!("{}{}", domain, serde_json::json!([name, key]));
    let digest = Sha256::digest(canonical.as_bytes());
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    encode(u128::from_be_bytes(bytes))
}
