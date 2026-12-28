use argon2::Argon2;
use rand::rngs::OsRng;

pub fn derive_key(password: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let _ = Argon2::default();
    let _ = OsRng;
    out
}
